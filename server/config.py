"""Environment configuration and JSON-lines logging.

Reads the NEXUS_* variables once (documented in server/.env.example) into a small frozen
dataclass. This is process configuration, not a contract object.
"""

from __future__ import annotations

import json
import logging
import os
import sys
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class Settings:
    db_url: str
    dashboard_token: str | None
    # R3c browser sessions. Defaults keep Settings(db_url, dashboard_token) valid.
    allowed_origins: tuple[str, ...] = ()
    session_idle_minutes: int = 30
    session_max_hours: int = 8
    dashboard_dist: str | None = None
    tls_enabled: bool = False


def _int_env(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    value = int(raw)
    if value <= 0:
        raise RuntimeError(f"{name} must be a positive integer, got {raw!r}")
    return value


def load_settings() -> Settings:
    """Read the environment. NEXUS_DB_URL is required and has no default."""
    db_url = os.environ.get("NEXUS_DB_URL", "").strip()
    if not db_url:
        raise RuntimeError("NEXUS_DB_URL is not set (see server/.env.example)")
    token = os.environ.get("NEXUS_DASHBOARD_TOKEN", "").strip() or None
    origins = tuple(
        o.strip().rstrip("/")
        for o in os.environ.get("NEXUS_ALLOWED_ORIGINS", "").split(",")
        if o.strip()
    )
    return Settings(
        db_url=db_url,
        dashboard_token=token,
        allowed_origins=origins,
        session_idle_minutes=_int_env("NEXUS_SESSION_IDLE_MINUTES", 30),
        session_max_hours=_int_env("NEXUS_SESSION_MAX_HOURS", 8),
        dashboard_dist=os.environ.get("NEXUS_DASHBOARD_DIST", "").strip() or None,
        tls_enabled=bool(os.environ.get("NEXUS_TLS_CERT", "").strip()),
    )


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=timezone.utc)
        out = {
            "ts": ts.strftime("%Y-%m-%dT%H:%M:%S.") + f"{ts.microsecond // 1000:03d}Z",
            "level": record.levelname,
            "logger": record.name,
            "msg": record.getMessage(),
        }
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            out.update(extra)
        if record.exc_info:
            out["exc"] = self.formatException(record.exc_info)
        return json.dumps(out, default=str)


def setup_logging(level: str | None = None) -> None:
    """Configure the root logger to write one JSON object per line to stderr."""
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(_JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level or os.environ.get("NEXUS_LOG_LEVEL", "INFO"))
