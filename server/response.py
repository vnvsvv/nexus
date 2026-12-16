"""Response commands: policy shared by nexus-api and the nexus-response worker (R8).

R8a: the checks nexus-api runs before it stores a manual command.
R8c: the nexus-response process (`python -m server.response`), the only process that
changes nftables. It runs the same checks again on the stored row before it touches
the firewall, so a row written by anything else is still re-checked.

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

Worker (R8c):
- Start-up: re-add every live block that is still active in the database with its
  remaining timeout (a reboot or `systemctl restart nftables` empties the set; adding
  an element that exists is a no-op), then sweep.
- Sweep (on NOTIFY nexus_response, else every 30 s): each queued gateway command is
  claimed FOR UPDATE SKIP LOCKED, re-validated (denied with the reason if it fails),
  executed, and gets a ResponseResult(executor="gateway"); the command becomes
  completed. Any command (gateway or endpoint) still queued after
  NEXUS_COMMAND_TTL_SECONDS becomes expired and is never run, so a restarted worker
  never applies an hours-old block (review on #39, answer 4).
- Execution: nft with fixed argument lists, values only after the checks above, never
  a shell, 5 s timeout. dry_run runs `nft --check` (validates against the live
  ruleset, applies nothing).
  block_destination and block_connection: add {dst_ip . proto . dst_port timeout Ns}
  to nexus_block_dst, so both block that destination for every source (review on #39,
  answer 2). Whether an established flow stops too depends on the rule order in
  lab/gateway/gateway-setup.sh (drop rules above `ct state established`).
  unblock: delete that element; "No such file" = executed, "already expired".
- Survives a database outage: logs, backs off, reconnects.
Runs as its own user with only CAP_NET_ADMIN (systemd/nexus-response.service).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import os
import subprocess
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from sqlalchemy import Connection, Engine, func, select
from sqlalchemy.exc import DBAPIError

from nexus_contracts import ResponseCommand, ResponseResult
from server import db

log = logging.getLogger("nexus.response")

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
        if not any(g.strip() for g in gateways.split(",")):  # "" and "," alike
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
    """Live (not dry-run) block commands whose timeout has not run out, that did not
    expire in the queue or end denied/failed, and that no live unblock frees (one that
    did not expire or end denied/failed)."""
    rc, rr = db.response_commands, db.response_results
    # Only a live unblock that did not end denied/failed frees a slot (review on #39).
    un, unr = rc.alias("un"), rr.alias("unr")
    unblocks = (
        select(un.c.params["block_id"].astext)
        .select_from(un.outerjoin(unr, unr.c.command_id == un.c.command_id))
        .where(
            un.c.action == "unblock",
            un.c.dry_run.is_(False),
            # An unblock that expired in the queue never ran: the block stays.
            un.c.status != "expired",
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
            rc.c.status != "expired",  # expired in the queue: never applied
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
    """SSE event response.updated for the dashboard (forwarded on /stream since #42)."""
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


# ---------- worker (R8c) ----------

NFT_TABLE = ("inet", "nexus")
NFT_SET = "nexus_block_dst"  # lab/gateway/gateway-setup.sh: ipv4_addr . inet_proto . inet_service
SUBPROCESS_TIMEOUT_S = 5.0
SWEEP_INTERVAL_S = 30.0
RECONCILE_ATTEMPTS = 5  # start-up reconcile retried while nft fails

Runner = Callable[[list[str]], subprocess.CompletedProcess]


def run_argv(argv: list[str]) -> subprocess.CompletedProcess:
    """The only place a command is executed: a fixed list, no shell, bounded time."""
    return subprocess.run(  # noqa: S603 - argv built from checked values only
        argv,
        capture_output=True,
        text=True,
        timeout=SUBPROCESS_TIMEOUT_S,
        check=False,
    )


def _element(params: dict[str, Any], timeout_s: int | None) -> str:
    out = f"{{ {params['dst_ip']} . {params['protocol'].lower()} . {params['dst_port']}"
    if timeout_s is not None:
        out += f" timeout {timeout_s}s"
    return out + " }"


def nft_add_argv(params: dict[str, Any], timeout_s: int) -> list[str]:
    return ["nft", "add", "element", *NFT_TABLE, NFT_SET, _element(params, timeout_s)]


def nft_delete_argv(params: dict[str, Any]) -> list[str]:
    return ["nft", "delete", "element", *NFT_TABLE, NFT_SET, _element(params, None)]


def check_argv(argv: list[str]) -> list[str]:
    """`nft --check`: parse and validate against the live ruleset, apply nothing."""
    return [argv[0], "--check", *argv[1:]]


def _safe(run: Runner, argv: list[str]) -> subprocess.CompletedProcess:
    """A missing binary or a hung nft becomes a failed result, never a crash loop."""
    try:
        return run(argv)
    except (OSError, subprocess.SubprocessError) as exc:
        return subprocess.CompletedProcess(
            argv, 127, "", f"{type(exc).__name__}: {exc}"
        )


def _err(proc: subprocess.CompletedProcess) -> str:
    return (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()[:500]


def _row_command(row: Any) -> ResponseCommand:
    return ResponseCommand.model_validate(
        {
            "command_id": row.command_id,
            "target_kind": row.target_kind,
            "endpoint_id": row.endpoint_id,
            "incident_id": row.incident_id,
            "action": row.action,
            "params": row.params,
            "requested_by": row.requested_by,
            "created_utc": db.iso_utc(row.created_utc),
            "dry_run": row.dry_run,
        }
    )


def recheck(row: Any, cfg: ResponseSettings) -> dict[str, Any]:
    """Re-validate a stored gateway command. Returns the params to act on."""
    try:
        cmd = _row_command(row)
    except ValueError as exc:
        raise PolicyError(
            f"stored command is not a valid ResponseCommand: {exc}"
        ) from None
    if cmd.action == "unblock":
        if cmd.target_kind != "gateway" or cmd.endpoint_id:
            raise PolicyError("unblock needs target_kind=gateway")
        params = cmd.params.model_dump(exclude_none=True)
        if "block_id" not in params:
            raise PolicyError("unblock needs params block_id")
        action = "block_connection" if "src_ip" in params else "block_destination"
        if action == "block_connection" and "src_port" not in params:
            raise PolicyError("unblock is missing the block's src_port")
        for key in ("protocol", "dst_ip", "dst_port"):
            if key not in params:
                raise PolicyError(f"unblock is missing the block's {key}")
        checked = check_block_params(action, {**params, "timeout_seconds": 10}, cfg)
        checked.pop("timeout_seconds")
        return {**checked, "block_id": params["block_id"]}
    if cmd.action not in BLOCK_ACTIONS:
        raise PolicyError(f"{cmd.action} is not a gateway action")
    check_shape(cmd)
    return check_block_params(cmd.action, cmd.params.model_dump(exclude_none=True), cfg)


def execute(
    action: str, params: dict[str, Any], dry_run: bool, run: Runner
) -> tuple[str, dict[str, Any]]:
    """Run one checked gateway action. Returns (ResponseResult.status, detail)."""
    if action == "unblock":
        argv = nft_delete_argv(params)
    else:
        argv = nft_add_argv(params, params["timeout_seconds"])
    detail: dict[str, Any] = {"argv": argv}
    if dry_run:
        proc = _safe(run, check_argv(argv))
        detail["check"] = "ok" if proc.returncode == 0 else _err(proc)
        detail["reason"] = "dry run: nft --check only, nothing applied"
        return "dry_run", detail
    proc = _safe(run, argv)
    if proc.returncode != 0:
        if action == "unblock" and "No such file" in _err(proc):
            detail["reason"] = "already expired"
            return "executed", detail
        detail["error"] = _err(proc)
        return "failed", detail
    return "executed", detail


def _finish(
    conn: Connection,
    command_id: str,
    status: str,
    detail: dict[str, Any],
    now: datetime,
    dry_run: bool | None = None,
) -> None:
    result = ResponseResult(
        command_id=command_id,
        executed_utc=db.iso_utc(now),
        status=status,
        executor="gateway",
        detail=detail,
    )
    conn.execute(
        db.response_results.insert().values(
            command_id=command_id,
            executed_utc=now,
            status=result.status,
            detail=result.detail,
            executor=result.executor,
        )
    )
    # The command row keeps the dry_run value it actually ran with (a forced dry run
    # included), so the cap and reconcile never count a block that was not applied.
    values: dict[str, Any] = {"status": "completed"}
    if dry_run is not None:
        values["dry_run"] = dry_run
    conn.execute(
        db.response_commands.update()
        .where(db.response_commands.c.command_id == command_id)
        .values(**values)
    )
    notify_updated(conn, command_id, {"status": "completed", "result": status})


class _NotInForce(Exception):
    """A live unblock whose block is not in force: nothing to delete."""


def _dest(params: dict[str, Any]) -> tuple[str, str, int]:
    """The nft element key: one element per destination, whatever the source."""
    return (str(params["protocol"]).upper(), params["dst_ip"], int(params["dst_port"]))


def in_force(
    conn: Connection, row: Any, params: dict[str, Any], cfg: ResponseSettings
) -> None:
    """Keep the database and the set in step (Anas, review of #41). The set holds one
    element per destination, so:
    - a live block on a destination that a live block already holds is denied (nft
      add would keep the old timeout on older kernels, and an unblock would lift both);
    - a live unblock deletes the element only if its own block is in force. A dry-run,
      expired, denied or already unblocked block never removes another block's element.
    """
    active = active_live_blocks(conn, datetime.now(UTC), cfg.default_timeout_s)
    if row.action in BLOCK_ACTIONS:
        for block_id, p, _ in active:
            if block_id != row.command_id and _dest(p) == _dest(params):
                raise PolicyError(f"destination already blocked by {block_id}")
        return
    if params["block_id"] not in {block_id for block_id, _, _ in active}:
        raise _NotInForce("block not in force: nothing to remove")


def process_one(engine: Engine, cfg: ResponseSettings, run: Runner) -> str | None:
    """Claim and run the oldest queued gateway command. Returns its id, or None."""
    rc = db.response_commands
    with engine.begin() as conn:
        row = conn.execute(
            select(rc)
            .where(
                rc.c.target_kind == "gateway",
                rc.c.status == "queued",
                rc.c.created_utc
                > datetime.now(UTC) - timedelta(seconds=cfg.command_ttl_s),
            )
            .order_by(rc.c.created_utc, rc.c.command_id)
            .limit(1)
            .with_for_update(skip_locked=True)
        ).first()
        if row is None:
            return None
        # The gateway's own switch wins over what was stored.
        dry_run = bool(row.dry_run) or cfg.force_dry_run
        try:
            params = recheck(row, cfg)
            if not dry_run:
                in_force(conn, row, params, cfg)
        except PolicyError as exc:
            status, detail = "denied", {"reason": exc.reason}
        except (KeyError, TypeError, ValueError) as exc:
            # A row written around the API must never crash-loop the worker.
            status = "denied"
            detail = {"reason": f"malformed stored command: {type(exc).__name__}"}
        except _NotInForce as exc:
            status, detail = "executed", {"reason": str(exc)}
            detail["block_id"] = params["block_id"]
        else:
            status, detail = execute(row.action, params, dry_run, run)
            if row.action in BLOCK_ACTIONS:
                detail["block_id"] = row.command_id
            else:
                detail["block_id"] = params["block_id"]
        _finish(conn, row.command_id, status, detail, datetime.now(UTC), dry_run)
    log.info(
        "gateway command done",
        extra={
            "fields": {
                "command_id": row.command_id,
                "action": row.action,
                "status": status,
                "argv": detail.get("argv"),
                "reason": detail.get("reason"),
                "error": detail.get("error"),
            }
        },
    )
    return row.command_id


def expire_queued_commands(
    engine: Engine, cfg: ResponseSettings, now: datetime
) -> list[str]:
    """Commands still queued after the TTL (gateway or endpoint) become expired and
    are never run or delivered later."""
    rc = db.response_commands
    with engine.begin() as conn:
        ids = list(
            conn.execute(
                rc.update()
                .where(
                    rc.c.status == "queued",
                    rc.c.created_utc <= now - timedelta(seconds=cfg.command_ttl_s),
                )
                .values(status="expired")
                .returning(rc.c.command_id)
            ).scalars()
        )
        for cid in ids:
            notify_updated(conn, cid, {"status": "expired"})
    if ids:
        log.info("queued commands expired", extra={"fields": {"command_ids": ids}})
    return ids


def sweep(engine: Engine, cfg: ResponseSettings, run: Runner) -> dict[str, int]:
    # Expire first: a worker that was down never runs what is now stale.
    expired = len(expire_queued_commands(engine, cfg, datetime.now(UTC)))
    done = 0
    while process_one(engine, cfg, run) is not None:
        done += 1
    return {k: v for k, v in {"gateway": done, "expired": expired}.items() if v}


def active_live_blocks(
    conn: Connection, now: datetime, default_timeout_s: int = 600
) -> list[tuple[str, dict[str, Any], int]]:
    """(command_id, params, remaining seconds) of executed live blocks still in force:
    executed, timeout not run out, no executed unblock names them."""
    rc, rr = db.response_commands, db.response_results
    unblocked = (
        select(rc.c.params["block_id"].astext)
        .join(rr, rr.c.command_id == rc.c.command_id)
        .where(rc.c.action == "unblock", rr.c.status == "executed")
        .scalar_subquery()
    )
    rows = conn.execute(
        select(rc.c.command_id, rc.c.params, rr.c.executed_utc)
        .join(rr, rr.c.command_id == rc.c.command_id)
        .where(
            rc.c.action.in_(sorted(BLOCK_ACTIONS)),
            rr.c.status == "executed",
            rc.c.dry_run.is_(False),
            rc.c.command_id.not_in(unblocked),
        )
        .order_by(rr.c.executed_utc)
    ).all()
    out = []
    for r in rows:
        # A row written around the API may lack the timeout: it ran with the default.
        timeout = r.params.get("timeout_seconds") or default_timeout_s
        ends = r.executed_utc + timedelta(seconds=timeout)
        remaining = math.ceil((ends - now).total_seconds())
        if remaining > 0:
            out.append((r.command_id, r.params, remaining))
    return out


def reconcile(
    engine: Engine, cfg: ResponseSettings, run: Runner, *, with_failures: bool = False
) -> Any:
    """Start-up: put active live blocks back with their remaining timeout. Adding an
    element that is still there changes nothing, so this needs no nft listing.
    Returns the number restored, or (restored, failed) with with_failures=True: the
    run loop retries a reconcile in which nft failed."""
    if cfg.force_dry_run:
        return (0, 0) if with_failures else 0
    with engine.connect() as conn:
        blocks = active_live_blocks(conn, datetime.now(UTC), cfg.default_timeout_s)
    restored = failed = 0
    for command_id, params, remaining in blocks:
        try:
            checked = check_block_params(
                "block_destination", {**params, "timeout_seconds": 10}, cfg
            )
        except PolicyError as exc:
            log.warning(
                "block not restored: policy changed",
                extra={"fields": {"command_id": command_id, "reason": exc.reason}},
            )
            continue
        argv = nft_add_argv(checked, remaining)
        proc = _safe(run, argv)
        fields = {"command_id": command_id, "argv": argv, "remaining_s": remaining}
        if proc.returncode == 0:
            restored += 1
            log.info("block restored", extra={"fields": fields})
        else:
            failed += 1
            log.error(
                "block not restored", extra={"fields": {**fields, "error": _err(proc)}}
            )
    return (restored, failed) if with_failures else restored


def run(
    engine: Engine,
    db_url: str,
    cfg: ResponseSettings,
    *,
    runner: Runner = run_argv,
    max_loops: int | None = None,
) -> None:
    """The nexus-response process."""
    from server.correlator import _psycopg_dsn, wait_for_notify

    log.info(
        "response worker starting",
        extra={
            "fields": {
                "force_dry_run": cfg.force_dry_run,
                "allowed_cidrs": [str(n) for n in cfg.allowed_cidrs],
            }
        },
    )
    loops, backoff, reconciled, attempts = 0, 5.0, False, 0
    listener: psycopg.Connection | None = None
    while max_loops is None or loops < max_loops:
        try:
            if listener is None:
                listener = psycopg.connect(_psycopg_dsn(db_url), autocommit=True)
                listener.execute(f"LISTEN {NOTIFY_RESPONSE}")
            if not reconciled:
                n, failed = reconcile(engine, cfg, runner, with_failures=True)
                attempts += 1
                # An nft failure is retried on the next loops (30 s), a few times.
                reconciled = failed == 0 or attempts >= RECONCILE_ATTEMPTS
                log.info(
                    "reconcile done",
                    extra={
                        "fields": {"restored": n, "failed": failed, "attempt": attempts}
                    },
                )
            counts = sweep(engine, cfg, runner)
            if counts:
                log.info("sweep done", extra={"fields": counts})
            backoff = 5.0
            loops += 1
            if max_loops is not None and loops >= max_loops:
                break
            wait_for_notify(listener, SWEEP_INTERVAL_S)
        except (DBAPIError, psycopg.Error) as exc:
            log.error("database unavailable, retrying in %.0f s: %s", backoff, exc)
            if listener is not None:
                try:
                    listener.close()
                except psycopg.Error:
                    log.debug("listener close failed")
                listener = None
            time.sleep(backoff)
            backoff = min(backoff * 2, 60.0)
    if listener is not None:
        listener.close()


def main() -> None:
    from server.config import load_settings, setup_logging

    setup_logging()
    settings = load_settings()
    run(db.get_engine(settings.db_url), settings.db_url, settings.response)


if __name__ == "__main__":
    main()
