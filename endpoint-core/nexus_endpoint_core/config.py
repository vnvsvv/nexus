"""A5-2 agent configuration: the ``NEXUS_*`` environment variables of the store, delivery, heartbeat and (A8) the agent
runtime (see ``.env.example``).

Fail closed: a missing or malformed value raises ``ConfigError``, which names the variable and NEVER quotes its value (a URL
may embed credentials, a token is a secret). HTTPS with certificate and hostname verification is the only default; ``http://``
needs ``NEXUS_ALLOW_INSECURE_HTTP=1`` and warns at start. There is no switch that turns verification off.
"""
from __future__ import annotations

import ipaddress
import logging
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

from .store import IncidentStore, StoreLimits

log = logging.getLogger(__name__)

API_SUFFIX = "/api/v1"
MAX_TOKEN_CHARS = 4096
_TOKEN = re.compile(r"[\x21-\x7e]+")          # printable ASCII, no space or newline: safe in one header line
_ENDPOINT = re.compile(r"[a-z0-9-]+")
_LIMITS = {
    "NEXUS_STORE_MAX_ROWS": "max_rows",
    "NEXUS_STORE_MAX_PENDING_ROWS": "max_pending_rows",
    "NEXUS_STORE_MAX_LOGICAL_BYTES": "max_logical_bytes",
    "NEXUS_STORE_MAX_PENDING_BYTES": "max_pending_bytes",
    "NEXUS_STORE_MAX_DOCUMENT_BYTES": "max_document_bytes",
    "NEXUS_STORE_KEEP_DELIVERED_S": "keep_delivered_s",
    "NEXUS_STORE_KEEP_REJECTED_ROWS": "keep_rejected_rows",
}
_TRUE, _FALSE = ("1", "true", "yes"), ("0", "false", "no")


class ConfigError(ValueError):
    """The configuration is unusable. The message names the setting, never its value."""


@dataclass(frozen=True)
class AgentConfig:
    """Process configuration (not a contract object). Validated on construction, so a hand-built one cannot skip a rule."""

    endpoint_id: str
    os_name: str                                  # "linux" | "windows", supplied by the adapter
    server_url: str                               # the API base, ending in /api/v1
    token: str = field(repr=False)
    store_path: Path
    ca_bundle: Path | None = None                 # replaces the system trust store when set
    allow_insecure_http: bool = False
    export_dir: Path | None = None
    requeue_quarantined: bool = False
    limits: StoreLimits = field(default_factory=StoreLimits)
    dry_run: bool = True
    rules_dir: Path | None = None                 # the agent runtime refuses to start without it
    host_ips: tuple[str, ...] = ()                # reported in the heartbeat instead of the discovered ones

    def __post_init__(self) -> None:
        if not isinstance(self.endpoint_id, str) or not _ENDPOINT.fullmatch(self.endpoint_id):
            raise ConfigError("NEXUS_ENDPOINT_ID must match ^[a-z0-9-]+$")
        if self.os_name not in ("linux", "windows"):
            raise ConfigError("os_name must be 'linux' or 'windows'")
        _check_url(self.server_url, self.allow_insecure_http)
        _check_token(self.token)
        if self.ca_bundle is not None and not Path(self.ca_bundle).is_file():
            raise ConfigError("NEXUS_CA_BUNDLE is not a readable file")
        if self.rules_dir is not None and not Path(self.rules_dir).is_dir():
            raise ConfigError("NEXUS_RULES_DIR is not a directory")
        if not isinstance(self.host_ips, tuple) or not all(usable_host_ip(ip) for ip in self.host_ips):
            raise ConfigError("NEXUS_HOST_IPS must be IP addresses of this host (no loopback, link-local or zone id)")
        object.__setattr__(self, "host_ips", tuple(str(ipaddress.ip_address(ip)) for ip in self.host_ips))   # one spelling


def usable_host_ip(text: str) -> bool:
    """An address the server can score a connection against: a literal, not loopback, link-local, multicast or unset."""
    if not isinstance(text, str) or "%" in text:
        return False
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return False
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def _check_url(url: str, allow_insecure_http: bool) -> None:
    try:
        parts = urlsplit(url)
        parts.port                                # noqa: B018 - raises ValueError for a bad port
    except (ValueError, TypeError, AttributeError):
        raise ConfigError("NEXUS_SERVER_URL is not a valid URL") from None
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ConfigError("NEXUS_SERVER_URL must be an https:// URL with a host")
    if parts.username is not None or parts.password is not None:
        raise ConfigError("NEXUS_SERVER_URL must not carry credentials")
    if parts.query or parts.fragment:
        raise ConfigError("NEXUS_SERVER_URL must not have a query or a fragment")
    # a wrong base answers 404, which delivery treats as a PERMANENT rejection of the row: refuse it here instead
    if not parts.path.rstrip("/").endswith(API_SUFFIX):
        raise ConfigError(f"NEXUS_SERVER_URL must end in {API_SUFFIX}")
    if parts.scheme == "http":
        if not allow_insecure_http:
            raise ConfigError("NEXUS_SERVER_URL is http://: set NEXUS_ALLOW_INSECURE_HTTP=1 only for a mock or an isolated lab")
        log.warning("INSECURE: the server URL is http://, the token and the incidents travel unencrypted")


def _check_token(token: str) -> None:
    if not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS or not _TOKEN.fullmatch(token):
        raise ConfigError("the endpoint token must be one line of printable ASCII without spaces")


def read_token_file(path: str | os.PathLike[str], *, posix: bool = os.name != "nt") -> str:
    """The token in ``path`` (surrounding whitespace removed). On POSIX a file that group or others can access in any way
    is refused without being read (the token lets its holder speak for this endpoint, and the endpoint is the machine an
    attacker is expected to be on); Windows mode bits say nothing about the ACL, so nothing is checked there."""
    try:
        info = os.stat(path)
        if not stat.S_ISREG(info.st_mode):
            raise ConfigError("NEXUS_ENDPOINT_TOKEN_FILE is not a regular file")
        if posix and info.st_mode & 0o077:
            raise ConfigError("NEXUS_ENDPOINT_TOKEN_FILE is accessible to group or other users: make it owned by the "
                              "agent's user with mode 600 (and issue a new token if others may have read it)")
        with open(path, "rb") as handle:
            raw = handle.read(MAX_TOKEN_CHARS + 3)
    except OSError:
        raise ConfigError("NEXUS_ENDPOINT_TOKEN_FILE cannot be read") from None
    try:
        token = raw.decode("ascii").strip()
    except UnicodeDecodeError:                    # also a UTF-16 file written by a Windows shell redirect
        raise ConfigError("NEXUS_ENDPOINT_TOKEN_FILE must be plain ASCII") from None
    _check_token(token)
    return token


def _flag(env: Mapping[str, str], name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in _TRUE:
        return True
    if raw in _FALSE:
        return False
    raise ConfigError(f"{name} must be 1/true/yes or 0/false/no")


def _limits(env: Mapping[str, str]) -> StoreLimits:
    unknown = sorted(n for n in env if n.startswith("NEXUS_STORE_") and n not in _LIMITS and n != "NEXUS_STORE_PATH")
    if unknown:
        raise ConfigError(f"unknown setting: {', '.join(unknown)}")     # a mistyped limit must not be silently ignored
    values: dict[str, int] = {}
    for name, attribute in _LIMITS.items():
        raw = env.get(name, "").strip()
        if raw:
            try:
                values[attribute] = int(raw)
            except ValueError:
                raise ConfigError(f"{name} must be an integer") from None
    try:
        return StoreLimits(**values)
    except ValueError as exc:                     # names the field and the rule, never the value
        raise ConfigError(f"NEXUS_STORE_*: {exc}") from None


def load_config(env: Mapping[str, str] | None = None, *, os_name: str) -> AgentConfig:
    """Read the environment (or ``env``). An empty value is the same as an unset one."""
    env = os.environ if env is None else env

    def get(name: str) -> str:
        return env.get(name, "").strip()

    token_file, token = get("NEXUS_ENDPOINT_TOKEN_FILE"), get("NEXUS_ENDPOINT_TOKEN")
    if token_file:
        if token:
            log.warning("NEXUS_ENDPOINT_TOKEN is ignored: NEXUS_ENDPOINT_TOKEN_FILE is set")
        token = read_token_file(token_file)       # a broken file is an error, never a fall back to the variable
    elif not token:
        hint = " (NEXUS_TOKEN is not read)" if get("NEXUS_TOKEN") else ""
        raise ConfigError(f"set NEXUS_ENDPOINT_TOKEN_FILE (preferred) or NEXUS_ENDPOINT_TOKEN{hint}")
    for name in ("NEXUS_ENDPOINT_ID", "NEXUS_SERVER_URL", "NEXUS_STORE_PATH"):
        if not get(name):
            raise ConfigError(f"{name} is not set")
    return AgentConfig(
        endpoint_id=get("NEXUS_ENDPOINT_ID"),
        os_name=os_name,
        server_url=get("NEXUS_SERVER_URL"),
        token=token,
        store_path=Path(get("NEXUS_STORE_PATH")),
        ca_bundle=Path(get("NEXUS_CA_BUNDLE")) if get("NEXUS_CA_BUNDLE") else None,
        allow_insecure_http=_flag(env, "NEXUS_ALLOW_INSECURE_HTTP", False),
        export_dir=Path(get("NEXUS_EXPORT_DIR")) if get("NEXUS_EXPORT_DIR") else None,
        requeue_quarantined=_flag(env, "NEXUS_REQUEUE_QUARANTINED_ON_START", False),
        limits=_limits(env),
        dry_run=_flag(env, "NEXUS_DRY_RUN", True),
        rules_dir=Path(get("NEXUS_RULES_DIR")) if get("NEXUS_RULES_DIR") else None,
        host_ips=tuple(part.strip() for part in get("NEXUS_HOST_IPS").split(",") if part.strip()),
    )


def open_store(config: AgentConfig) -> IncidentStore:
    """``IncidentStore.open`` with the configured path, limits, export directory and requeue-on-start."""
    return IncidentStore.open(config.store_path, config.limits, endpoint_id=config.endpoint_id,
                              export_dir=config.export_dir, requeue_quarantined=config.requeue_quarantined)
