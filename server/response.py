"""Response commands: policy shared by nexus-api and nexus-response (R8).

R8a (this file today): the checks nexus-api runs before it stores a manual command.
The nexus-response worker (R8c) will import the same functions and run them again
before it touches nftables, so a row written by anything else is still re-checked.

Plan: /mnt/project-files/server-r8/R8-plan.md. Rules (docs/04 §3, prompts/RAKAN §6):
- Closed set of actions with typed params (contract ResponseCommand / ResponseParams).
  Each action accepts exactly its own params; anything else is rejected.
- terminate_process goes to the endpoint queue. pid and binary are copied from the
  incident's process node, never trusted from the client.
- block_destination / block_connection / unblock are gateway commands. IPv4 only (the
  nft sets are ipv4_addr), only inside NEXUS_RESPONSE_ALLOWED_CIDRS, never a gateway
  address, a protected net (management), loopback, multicast, link-local or broadcast.
- unblock names the block by block_id (= the block command's command_id); the tuple is
  copied from that command.
- dry_run is forced on while NEXUS_RESPONSE_DRY_RUN is true (the default). A client can
  ask for a dry run, never force a live one.
- Never automatic in v1: nothing here creates commands; only POST /response/commands
  does, for a responder.

Worker (R8c, not written yet): wakes on NOTIFY nexus_response plus a sweep, runs nft
with fixed argument lists (never a shell string), records ResponseResult with
executor="gateway". Runs as its own user with only CAP_NET_ADMIN.
"""

from __future__ import annotations

import ipaddress
import json
import os
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import Connection, func, select

from nexus_contracts import ResponseCommand
from server import db

NOTIFY_RESPONSE = "nexus_response"  # payload: command_id; LISTENed by nexus-response
NOTIFY_EVENT = "nexus_event"  # SSE bus (ti.NOTIFY_EVENT): {type, id, payload_summary}
DASHBOARD_TOKEN_USER = "dashboard-token"  # reserved username (R3c follow-up, PR #29)

ENDPOINT_ACTIONS = frozenset({"terminate_process"})
BLOCK_ACTIONS = frozenset({"block_destination", "block_connection"})
GATEWAY_ACTIONS = BLOCK_ACTIONS | {"unblock"}

# Params each action takes: (required, optional). Anything else is rejected.
PARAMS: dict[str, tuple[frozenset[str], frozenset[str]]] = {
    "terminate_process": (
        frozenset({"process_instance_id"}),
        frozenset({"pid", "binary"}),
    ),
    "block_destination": (
        frozenset({"protocol", "dst_ip", "dst_port"}),
        frozenset({"timeout_seconds"}),
    ),
    "block_connection": (
        frozenset({"protocol", "src_ip", "src_port", "dst_ip", "dst_port"}),
        frozenset({"timeout_seconds"}),
    ),
    "unblock": (frozenset({"block_id"}), frozenset()),
}

# Copied from the block command into an unblock, so the worker needs only its own row.
BLOCK_TUPLE_KEYS = ("protocol", "src_ip", "src_port", "dst_ip", "dst_port")

# Serializes the cap and rate checks with the insert (two-int advisory lock namespace,
# like db.CONNECTION_LOCK_NS).
RESPONSE_LOCK_NS = 0x4E58_0008  # "NX" + 8


class PolicyError(Exception):
    """A command the policy refuses. status 400 (bad request) or 429 (cap / rate)."""

    def __init__(self, reason: str, status: int = 400) -> None:
        super().__init__(reason)
        self.reason = reason
        self.status = status


def _cidrs(value: str) -> tuple[ipaddress.IPv4Network, ...]:
    out = []
    for item in value.split(","):
        item = item.strip()
        if item:
            out.append(ipaddress.IPv4Network(item, strict=False))
    return tuple(out)


def _bool_env(env: Any, name: str, default: bool) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    raise RuntimeError(f"{name} must be true or false, got {raw!r}")


def _int_env(env: Any, name: str, default: int, lo: int, hi: int) -> int:
    raw = env.get(name, "").strip()
    value = int(raw) if raw else default
    if not lo <= value <= hi:
        raise RuntimeError(f"{name} must be in {lo}..{hi}, got {value}")
    return value


@dataclass(frozen=True)
class ResponseSettings:
    """NEXUS_RESPONSE_* (see server/.env.example). Process configuration only."""

    force_dry_run: bool = True
    allowed_cidrs: tuple[ipaddress.IPv4Network, ...] = field(
        default_factory=lambda: _cidrs("192.168.10.0/24,192.168.20.0/24")
    )
    protected_cidrs: tuple[ipaddress.IPv4Network, ...] = field(
        default_factory=lambda: _cidrs("192.168.56.0/24")
    )
    gateway_ips: frozenset[str] = frozenset({"192.168.10.1", "192.168.20.1"})
    default_timeout_s: int = 600
    max_active_blocks: int = 20
    rate_per_minute: int = 10
    command_ttl_s: int = 300  # endpoint commands not polled by then are not delivered

    @classmethod
    def from_env(cls, env: Any = None) -> ResponseSettings:
        e = os.environ if env is None else env
        gateways = e.get("NEXUS_GATEWAY_IPS", "192.168.10.1,192.168.20.1")
        if not gateways.strip():
            raise RuntimeError(
                "NEXUS_GATEWAY_IPS is empty: the gateway must never be blockable"
            )
        return cls(
            force_dry_run=_bool_env(e, "NEXUS_RESPONSE_DRY_RUN", True),
            allowed_cidrs=_cidrs(
                e.get("NEXUS_RESPONSE_ALLOWED_CIDRS", "192.168.10.0/24,192.168.20.0/24")
            ),
            protected_cidrs=_cidrs(
                e.get("NEXUS_RESPONSE_PROTECTED_CIDRS", "192.168.56.0/24")
            ),
            gateway_ips=frozenset(
                str(ipaddress.IPv4Address(g.strip()))
                for g in gateways.split(",")
                if g.strip()
            ),
            default_timeout_s=_int_env(
                e, "NEXUS_RESPONSE_DEFAULT_TIMEOUT", 600, 10, 86400
            ),
            max_active_blocks=_int_env(
                e, "NEXUS_RESPONSE_MAX_ACTIVE_BLOCKS", 20, 1, 10000
            ),
            rate_per_minute=_int_env(e, "NEXUS_RESPONSE_RATE_PER_MIN", 10, 1, 10000),
            command_ttl_s=_int_env(e, "NEXUS_COMMAND_TTL_SECONDS", 300, 10, 86400),
        )


# ---------- pure checks (no database) ----------


def check_ip(value: str, cfg: ResponseSettings) -> str:
    """Return the canonical IPv4 text, or raise PolicyError with the reason."""
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise PolicyError(f"not an IPv4 address: {value!r}") from None
    text = str(ip)
    if text in cfg.gateway_ips:
        raise PolicyError(f"{text} is a gateway address")
    if (
        ip.is_loopback
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_link_local
        or ip.is_reserved
        or text == "255.255.255.255"
    ):
        raise PolicyError(f"{text} is not a unicast host address")
    for net in cfg.protected_cidrs:
        if ip in net:
            raise PolicyError(f"{text} is in the protected network {net}")
    if text.endswith((".0", ".255")):
        # Lab nets are /24: refuse their network/broadcast addresses even when an
        # allowed CIDR is broader (review on #39).
        raise PolicyError(f"{text} is not a host address")
    for net in cfg.allowed_cidrs:
        if ip in net:
            if (
                ip in (net.network_address, net.broadcast_address)
                and net.prefixlen < 31
            ):
                raise PolicyError(f"{text} is not a host address of {net}")
            return text
    raise PolicyError(f"{text} is outside NEXUS_RESPONSE_ALLOWED_CIDRS")


def _check_port(value: int, name: str) -> int:
    if not 1 <= value <= 65535:
        raise PolicyError(f"params.{name} must be 1..65535")
    return value


def check_shape(cmd: ResponseCommand) -> None:
    """target_kind, endpoint_id and the params keys must fit the action."""
    want_kind = "endpoint" if cmd.action in ENDPOINT_ACTIONS else "gateway"
    if cmd.target_kind != want_kind:
        raise PolicyError(f"{cmd.action} needs target_kind={want_kind}")
    if want_kind == "endpoint" and not cmd.endpoint_id:
        raise PolicyError(f"{cmd.action} needs endpoint_id")
    if want_kind == "gateway" and cmd.endpoint_id:
        raise PolicyError("gateway commands take no endpoint_id")
    required, optional = PARAMS[cmd.action]
    given = set(cmd.params.model_dump(exclude_none=True))
    missing = sorted(required - given)
    if missing:
        raise PolicyError(f"{cmd.action} needs params {', '.join(missing)}")
    extra = sorted(given - required - optional)
    if extra:
        raise PolicyError(f"{cmd.action} does not take params {', '.join(extra)}")


def check_block_params(
    action: str, params: dict[str, Any], cfg: ResponseSettings
) -> dict[str, Any]:
    """Validated, normalized params of a block command (timeout filled in).
    The worker (R8c) calls this again on the stored row."""
    out: dict[str, Any] = {"protocol": params["protocol"]}
    if params["protocol"] not in ("TCP", "UDP"):
        raise PolicyError("params.protocol must be TCP or UDP")
    if action == "block_connection":
        out["src_ip"] = check_ip(params["src_ip"], cfg)
        out["src_port"] = _check_port(params["src_port"], "src_port")
    out["dst_ip"] = check_ip(params["dst_ip"], cfg)
    out["dst_port"] = _check_port(params["dst_port"], "dst_port")
    if out.get("src_ip") == out["dst_ip"]:
        raise PolicyError("src_ip and dst_ip are the same")
    timeout = params.get("timeout_seconds") or cfg.default_timeout_s
    if not 10 <= timeout <= 86400:
        raise PolicyError("params.timeout_seconds must be 10..86400")
    out["timeout_seconds"] = timeout
    return out


# ---------- checks that read the database ----------


def _terminate_params(
    conn: Connection, cmd: ResponseCommand, params: dict[str, Any]
) -> dict[str, Any]:
    if not cmd.incident_id:
        raise PolicyError("terminate_process needs incident_id")
    inc = db.incidents
    document = conn.execute(
        select(inc.c.document).where(
            (inc.c.endpoint_id == cmd.endpoint_id)
            & (inc.c.incident_id == cmd.incident_id)
        )
    ).scalar_one_or_none()
    if document is None:
        raise PolicyError("incident not found on that endpoint")
    piid = params["process_instance_id"]
    node = next(
        (
            n
            for n in document.get("process_nodes") or []
            if n.get("process_instance_id") == piid
        ),
        None,
    )
    if node is None:
        raise PolicyError("process_instance_id is not a process of that incident")
    if node.get("placeholder") or node.get("pid") is None or not node.get("binary"):
        raise PolicyError("that process node has no observed pid and binary")
    if node["pid"] <= 4:  # the endpoint gate stays authoritative; refuse early too
        raise PolicyError("protected pid")
    for key in ("pid", "binary"):
        if key in params and params[key] != node[key]:
            raise PolicyError(f"params.{key} does not match the incident")
    return {"process_instance_id": piid, "pid": node["pid"], "binary": node["binary"]}


def _unblock_params(conn: Connection, block_id: str) -> dict[str, Any]:
    rc = db.response_commands
    row = conn.execute(
        select(rc.c.action, rc.c.params).where(rc.c.command_id == block_id)
    ).first()
    if row is None or row.action not in BLOCK_ACTIONS:
        raise PolicyError("block_id is not a block command")
    out: dict[str, Any] = {"block_id": block_id}
    for key in BLOCK_TUPLE_KEYS:
        if key in row.params:
            out[key] = row.params[key]
    return out


def prepare(
    conn: Connection, cmd: ResponseCommand, cfg: ResponseSettings
) -> dict[str, Any]:
    """Check a requested command; return the params to store. Raises PolicyError."""
    check_shape(cmd)
    params = cmd.params.model_dump(exclude_none=True)
    if cmd.incident_id is not None:
        found = conn.execute(
            select(db.incidents.c.endpoint_id).where(
                db.incidents.c.incident_id == cmd.incident_id
            )
        ).first()
        if found is None:
            raise PolicyError("incident not found")
    if cmd.action == "terminate_process":
        return _terminate_params(conn, cmd, params)
    if cmd.action == "unblock":
        return _unblock_params(conn, params["block_id"])
    return check_block_params(cmd.action, params, cfg)


def lock(conn: Connection) -> None:
    """Serialize cap/rate checks and inserts until the transaction ends."""
    conn.execute(select(func.pg_advisory_xact_lock(RESPONSE_LOCK_NS, 0)))


def active_blocks(conn: Connection, now: Any) -> int:
    """Live (not dry-run) block commands whose timeout has not run out, that no unblock
    names and that did not end denied/failed."""
    rc, rr = db.response_commands, db.response_results
    # Only a live unblock that did not end denied/failed frees a slot (review on #39).
    un, unr = rc.alias("un"), rr.alias("unr")
    unblocks = (
        select(un.c.params["block_id"].astext)
        .select_from(un.outerjoin(unr, unr.c.command_id == un.c.command_id))
        .where(
            un.c.action == "unblock",
            un.c.dry_run.is_(False),
            unr.c.status.is_(None) | unr.c.status.not_in(["denied", "failed"]),
        )
        .scalar_subquery()
    )
    # A block lives from its execution (result time); until then from its creation.
    ends = func.coalesce(rr.c.executed_utc, rc.c.created_utc) + func.make_interval(
        0, 0, 0, 0, 0, 0, rc.c.params["timeout_seconds"].as_integer()
    )
    return conn.execute(
        select(func.count())
        .select_from(rc.outerjoin(rr, rr.c.command_id == rc.c.command_id))
        .where(
            rc.c.action.in_(sorted(BLOCK_ACTIONS)),
            rc.c.dry_run.is_(False),
            ends > now,
            rc.c.command_id.not_in(unblocks),
            (rr.c.status.is_(None)) | (rr.c.status.not_in(["denied", "failed"])),
        )
    ).scalar_one()


def recent_by(conn: Connection, requested_by: str, since: Any) -> int:
    rc = db.response_commands
    return conn.execute(
        select(func.count()).where(
            rc.c.requested_by == requested_by, rc.c.created_utc > since
        )
    ).scalar_one()


def notify_updated(conn: Connection, command_id: str, summary: dict[str, Any]) -> None:
    """SSE event response.updated for the dashboard (forwarded once #37 lists it)."""
    payload = {"type": "response.updated", "id": command_id, "payload_summary": summary}
    conn.execute(select(func.pg_notify(NOTIFY_EVENT, json.dumps(payload))))


def dashboard_token_accounts(conn: Connection) -> list[tuple[int, str]]:
    """Deploy check (Anas): must be empty before manual response routes are used."""
    a = db.analysts
    return [
        (r.analyst_id, r.username)
        for r in conn.execute(
            select(a.c.analyst_id, a.c.username).where(
                a.c.username == DASHBOARD_TOKEN_USER
            )
        )
    ]
