"""Gateway connection registry (process: nexus-registry).

Roadmap: R4. Reads `conntrack -E -e NEW,DESTROY -o timestamp,extended`, parses each line
(regex approach of lab/gateway/conntrack-parse-example.py, moved here and tested) and
writes gateway_connections:

- NEW: insert a row with state=new and NOTIFY nexus_registry (payload: the id) in the
  same transaction, so the correlator retries pending correlations.
- DESTROY: close the newest open row with the same original-direction tuple
  (last_seen_utc, the four counters, state=closed).

Rules:
- The row id is derived from protocol + tuple + first-seen time, and the insert is
  ON CONFLICT DO NOTHING, so replaying the same lines (restart, --conntrack-file twice)
  never duplicates a row.
- A DESTROY with no open row (for example the registry started mid-connection) is
  logged and skipped. Its first_seen_utc is unknown and is never invented.
- IPv6, UPDATE events and unparseable lines are logged and skipped.
- Loopback connections (127.0.0.0/8 on either side, e.g. the gateway's own psql and
  Postgres traffic) are skipped: they never cross a lab interface and only add noise.
- conntrack runs with a fixed argument list, never a shell string, and is restarted
  when it exits. One bad line never stops the loop.
- Coverage (health marker): while conntrack runs and every event is stored, the
  current registry_coverage row's alive_utc moves forward every HEARTBEAT_SECONDS.
  conntrack exiting, a line that is not an event (e.g. its ENOBUFS warning: events
  were lost) or a failed write ends that row and starts a new one, so the correlator
  can tell "no record" (covered, nothing seen) from "coverage unknown" (a gap).

Run:  python -m server.registry                       (needs CAP_NET_ADMIN)
Test: python -m server.registry --conntrack-file lines.txt
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import logging
import os
import queue
import re
import secrets
import subprocess
import threading
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import Engine, func, select, update
from sqlalchemy.dialects.postgresql import insert

from nexus_contracts import GatewayConnection
from server import db

log = logging.getLogger("nexus.registry")

NOTIFY_CONNECTION = "nexus_registry"
CONNTRACK_ARGV = ["conntrack", "-E", "-e", "NEW,DESTROY", "-o", "timestamp,extended"]
RESTART_DELAY_SECONDS = 2.0
HEARTBEAT_SECONDS = 5.0

# [1794738606.012345]     [NEW] ipv4     2 tcp      6 120 SYN_SENT src=... dport=...
LINE = re.compile(
    r"^\[(?P<sec>\d+)(?:\.(?P<frac>\d+))?\]\s+\[(?P<ev>NEW|DESTROY|UPDATE)\]\s+"
    r"(?P<family>ipv4|ipv6)\s+\d+\s+(?P<proto>tcp|udp|icmp)\s+\d+\s+(?P<rest>.*)$"
)
KV = re.compile(r"(\w[\w-]*)=(\S+)")


# ---------- configuration ----------
@dataclass(frozen=True)
class RegistrySettings:
    """Registry process configuration (not a contract object)."""

    endpoint_ips: dict[str, str]  # ip -> endpoint_id
    gateway_ips: frozenset[str]
    interface_subnets: tuple[tuple[str, ipaddress.IPv4Network], ...]


def _pairs(value: str) -> list[tuple[str, str]]:
    out = []
    for item in value.split(","):
        item = item.strip()
        if item:
            name, _, val = item.partition(":")
            out.append((name.strip(), val.strip()))
    return out


def load_registry_settings(env: dict[str, str] | None = None) -> RegistrySettings:
    """NEXUS_ENDPOINT_IPS, NEXUS_GATEWAY_IPS, NEXUS_INTERFACE_SUBNETS (see .env.example)."""
    e = os.environ if env is None else env
    endpoints = _pairs(
        e.get(
            "NEXUS_ENDPOINT_IPS",
            "linux-vm-01:192.168.10.10,windows-vm-01:192.168.20.10",
        )
    )
    gateways = e.get("NEXUS_GATEWAY_IPS", "192.168.10.1,192.168.20.1")
    subnets = _pairs(
        e.get(
            "NEXUS_INTERFACE_SUBNETS",
            "ens-lin:192.168.10.0/24,ens-win:192.168.20.0/24",
        )
    )
    return RegistrySettings(
        endpoint_ips={ip: eid for eid, ip in endpoints},
        gateway_ips=frozenset(g.strip() for g in gateways.split(",") if g.strip()),
        interface_subnets=tuple(
            (name, ipaddress.IPv4Network(net)) for name, net in subnets
        ),
    )


# ---------- parsing ----------
@dataclass(frozen=True)
class ConntrackEvent:
    """One parsed conntrack line (internal; the contract object is GatewayConnection)."""

    event: str  # NEW | DESTROY | UPDATE
    protocol: str  # TCP | UDP | ICMP
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    ts: datetime
    packets_orig: int | None = None
    bytes_orig: int | None = None
    packets_reply: int | None = None
    bytes_reply: int | None = None


def _ts(sec: str, frac: str | None) -> datetime:
    # Split on the dot instead of float() so microseconds are exact.
    micro = int((frac or "0")[:6].ljust(6, "0"))
    return datetime.fromtimestamp(int(sec), tz=timezone.utc) + timedelta(
        microseconds=micro
    )


def _int(d: dict[str, str], key: str) -> int | None:
    v = d.get(key)
    return int(v) if v is not None and v.isdigit() else None


def parse_line(line: str) -> ConntrackEvent | None:
    """Parse one `conntrack -E -o timestamp,extended` line. None if not usable."""
    m = LINE.match(line.strip())
    if not m or m.group("family") != "ipv4":
        return None
    # First src= starts the original direction, the second src= the reply direction.
    orig: dict[str, str] = {}
    reply: dict[str, str] = {}
    seen_src = 0
    for k, v in KV.findall(m.group("rest")):
        if k == "src":
            seen_src += 1
        (orig if seen_src <= 1 else reply).setdefault(k, v)
    if "src" not in orig or "dst" not in orig:
        return None
    try:
        ts = _ts(m.group("sec"), m.group("frac"))
    except (OverflowError, OSError, ValueError):  # timestamp out of range
        return None
    return ConntrackEvent(
        event=m.group("ev"),
        protocol=m.group("proto").upper(),
        src_ip=orig["src"],
        src_port=_int(orig, "sport") or 0,  # ICMP has no ports
        dst_ip=orig["dst"],
        dst_port=_int(orig, "dport") or 0,
        ts=ts,
        packets_orig=_int(orig, "packets"),
        bytes_orig=_int(orig, "bytes"),
        packets_reply=_int(reply, "packets"),
        bytes_reply=_int(reply, "bytes"),
    )


# ---------- mapping to GatewayConnection ----------
def connection_id(ev: ConntrackEvent) -> str:
    """Stable id: the same NEW line always gives the same id (idempotent replay)."""
    key = f"{ev.protocol}|{ev.src_ip}|{ev.src_port}|{ev.dst_ip}|{ev.dst_port}|{ev.ts.isoformat()}"
    return "gw:conn-" + hashlib.sha256(key.encode()).hexdigest()[:16]


def ingress_interface(src_ip: str, s: RegistrySettings) -> str | None:
    """Interface the initiator's packets arrived on; None when the gateway itself
    originated the connection (nothing ingressed)."""
    if src_ip in s.gateway_ips:
        return None
    ip = ipaddress.IPv4Address(src_ip)
    for name, net in s.interface_subnets:
        if ip in net:
            return name
    return None


def new_connection(ev: ConntrackEvent, s: RegistrySettings) -> GatewayConnection:
    """GatewayConnection for a NEW event."""
    internal = ev.src_ip in s.gateway_ips or ev.dst_ip in s.gateway_ips
    return GatewayConnection(
        gateway_connection_id=connection_id(ev),
        protocol=ev.protocol,
        orig_src_ip=ev.src_ip,
        orig_src_port=ev.src_port,
        orig_dst_ip=ev.dst_ip,
        orig_dst_port=ev.dst_port,
        first_seen_utc=db.iso_utc(ev.ts),
        ingress_interface=ingress_interface(ev.src_ip, s),
        src_endpoint_id=s.endpoint_ips.get(ev.src_ip),
        dst_endpoint_id=s.endpoint_ips.get(ev.dst_ip),
        state="new",
        scope="gateway-internal" if internal else "routed",
    )


def closed_fields(ev: ConntrackEvent) -> dict[str, Any]:
    """GatewayConnection fields a DESTROY event sets (contract names, exclude_none)."""
    fields: dict[str, Any] = {
        "last_seen_utc": db.iso_utc(ev.ts),
        "packets_orig": ev.packets_orig,
        "bytes_orig": ev.bytes_orig,
        "packets_reply": ev.packets_reply,
        "bytes_reply": ev.bytes_reply,
        "state": "closed",
    }
    return {k: v for k, v in fields.items() if v is not None}


def _to_row(fields: dict[str, Any]) -> dict[str, Any]:
    row = dict(fields)
    for k in ("first_seen_utc", "last_seen_utc"):
        if k in row:
            row[k] = db.parse_utc(row[k])
    row.pop("flow_ids", None)  # linked by gateway_flows, not stored here
    return row


# ---------- database ----------
def is_loopback(ev: ConntrackEvent) -> bool:
    """True when either side of the original tuple is a loopback address."""
    try:
        return (
            ipaddress.ip_address(ev.src_ip).is_loopback
            or ipaddress.ip_address(ev.dst_ip).is_loopback
        )
    except ValueError:
        return False


def handle(engine: Engine, ev: ConntrackEvent, s: RegistrySettings) -> str | None:
    """Apply one event. Returns the gateway_connection_id written, or None."""
    if is_loopback(ev):
        log.debug("loopback skipped", extra={"fields": {"tuple": _tuple(ev)}})
        return None
    t = db.gateway_connections
    if ev.event == "NEW":
        conn = new_connection(ev, s)
        row = _to_row(conn.model_dump(exclude_none=True))
        with engine.begin() as c:
            # RETURNING, not rowcount: with psycopg, rowcount is -1 for ON CONFLICT DO NOTHING.
            inserted = c.execute(
                insert(t)
                .values(**row)
                .on_conflict_do_nothing(index_elements=["gateway_connection_id"])
                .returning(t.c.gateway_connection_id)
            ).scalar_one_or_none()
            if inserted is not None:
                c.execute(
                    select(
                        func.pg_notify(NOTIFY_CONNECTION, conn.gateway_connection_id)
                    )
                )
        return conn.gateway_connection_id
    if ev.event == "DESTROY":
        newest_open = (
            select(t.c.gateway_connection_id)
            .where(
                t.c.protocol == ev.protocol,
                t.c.orig_src_ip == ev.src_ip,
                t.c.orig_src_port == ev.src_port,
                t.c.orig_dst_ip == ev.dst_ip,
                t.c.orig_dst_port == ev.dst_port,
                t.c.state != "closed",
                t.c.first_seen_utc <= ev.ts,
            )
            .order_by(t.c.first_seen_utc.desc())
            .limit(1)
            .scalar_subquery()
        )
        with engine.begin() as c:
            gid = c.execute(
                update(t)
                .where(t.c.gateway_connection_id == newest_open)
                .values(**_to_row(closed_fields(ev)))
                .returning(t.c.gateway_connection_id)
            ).scalar_one_or_none()
        if gid is None:
            log.info(
                "DESTROY without an open row, skipped",
                extra={"fields": {"tuple": _tuple(ev), "ts": db.iso_utc(ev.ts)}},
            )
        return gid
    log.debug("ignored event", extra={"fields": {"event": ev.event}})
    return None


def _tuple(ev: ConntrackEvent) -> str:
    return f"{ev.protocol} {ev.src_ip}:{ev.src_port}->{ev.dst_ip}:{ev.dst_port}"


def process_lines(engine: Engine, lines: Iterable[str], s: RegistrySettings) -> int:
    """Apply every usable line. Returns how many events wrote a row."""
    written = 0
    for line in lines:
        if not line.strip():
            continue
        try:  # one bad line never stops the loop, whether parsing or writing fails
            ev = parse_line(line)
            if ev is None:
                log.debug(
                    "unparsed line", extra={"fields": {"line": line.strip()[:200]}}
                )
                continue
            if handle(engine, ev, s):
                written += 1
        except Exception:
            log.exception("line failed", extra={"fields": {"line": line.strip()[:200]}})
    return written


# ---------- coverage (health marker) ----------
COVERAGE_RETENTION = timedelta(days=30)
CONNTRACK_EVENTS_SYSCTL = "/proc/sys/net/netfilter/nf_conntrack_events"
EVENT_LINE = re.compile(r"^\[\d+(?:\.\d+)?\]\s+\[(?:NEW|DESTROY|UPDATE)\]\s")
IPV4_EVENT_LINE = re.compile(
    r"^\[\d+(?:\.\d+)?\]\s+\[(?:NEW|DESTROY|UPDATE)\]\s+ipv4\s"
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def coverage_start(engine: Engine) -> str:
    """Open a new coverage row (a new unbroken session). Returns its id."""
    sid = f"regcov-{secrets.token_hex(8)}"
    now = _now()
    with engine.begin() as c:
        c.execute(
            insert(db.registry_coverage).values(
                session_id=sid, started_utc=now, alive_utc=now
            )
        )
    log.info("coverage started", extra={"fields": {"session_id": sid}})
    return sid


def coverage_alive(engine: Engine, sid: str, at: datetime) -> None:
    """Move the session's alive_utc forward to `at` (never back)."""
    t = db.registry_coverage
    with engine.begin() as c:
        c.execute(
            update(t)
            .where(t.c.session_id == sid)
            .values(alive_utc=func.greatest(t.c.alive_utc, at))
        )


def coverage_prune(engine: Engine, now: datetime | None = None) -> int:
    """Delete sessions that ended more than COVERAGE_RETENTION ago. Returns the count."""
    t = db.registry_coverage
    cutoff = (now or _now()) - COVERAGE_RETENTION
    with engine.begin() as c:
        return c.execute(t.delete().where(t.c.alive_utc < cutoff)).rowcount or 0


def conntrack_events_enabled(path: str = CONNTRACK_EVENTS_SYSCTL) -> bool | None:
    """net.netfilter.nf_conntrack_events: False when 0 (conntrack -E stays silent)."""
    try:
        with open(path, encoding="ascii") as f:
            return f.read().strip() != "0"
    except OSError:
        return None  # not readable here (tests, other kernels): do not decide


def is_event_line(line: str) -> bool:
    """True for any conntrack event line (any family or protocol); False otherwise."""
    return EVENT_LINE.match(line.strip()) is not None


class Session:
    """Coverage bookkeeping for one conntrack process. Never raises.

    alive_utc only moves to the read time of the last line that was fully handled
    (or to now when nothing is waiting), so a backlog never claims time that has not
    been processed yet.
    """

    def __init__(
        self, engine: Engine, heartbeat_s: float, enabled: bool = True
    ) -> None:
        self.engine = engine
        self.heartbeat_s = heartbeat_s
        self.enabled = enabled
        self.sid: str | None = None
        self.last_beat = 0.0
        if enabled:
            self.restart()

    def restart(self) -> None:
        """Start a new coverage row; on failure, retry at the next beat."""
        if not self.enabled:
            return
        try:
            self.sid = coverage_start(self.engine)
            self.last_beat = time.monotonic()
        except Exception:
            self.sid = None
            log.exception("coverage start failed")

    def gap(self, reason: str) -> None:
        log.warning("coverage gap", extra={"fields": {"reason": reason}})
        self.restart()

    def beat(self, at: datetime) -> None:
        if not self.enabled:
            return
        if self.sid is None:
            self.restart()
            return
        if time.monotonic() - self.last_beat < self.heartbeat_s:
            return
        try:
            coverage_alive(self.engine, self.sid, at)
            self.last_beat = time.monotonic()
        except Exception:
            log.exception("coverage heartbeat failed")
            self.sid = None  # the next beat opens a new row: the gap stays visible


Item = tuple[str, datetime] | None


def follow(
    engine: Engine,
    lines: queue.Queue[Item],
    s: RegistrySettings,
    heartbeat_s: float = HEARTBEAT_SECONDS,
    coverage: bool = True,
) -> int:
    """Apply (line, read time) items from a reader thread until it sends None.

    Returns how many events wrote a row.
    """
    session = Session(engine, heartbeat_s, enabled=coverage)
    written = 0
    while True:
        try:
            item = lines.get(timeout=heartbeat_s)
        except queue.Empty:
            session.beat(_now())  # nothing waiting: everything read is handled
            continue
        if item is None:
            break
        line, read_at = item
        if not line.strip():
            continue
        if not is_event_line(line):
            # conntrack prints warnings (e.g. ENOBUFS: the kernel dropped events)
            # on the same stream: events may be missing from here on.
            log.warning(
                "conntrack message", extra={"fields": {"line": line.strip()[:200]}}
            )
            session.gap("conntrack message")
            continue
        try:
            ev = parse_line(line)
            if ev is None:
                if IPV4_EVENT_LINE.match(line.strip()):
                    log.warning(
                        "unparsed IPv4 event",
                        extra={"fields": {"line": line.strip()[:200]}},
                    )
                    session.gap("unparsed IPv4 event")
                    continue
            elif handle(engine, ev, s):
                written += 1
        except Exception:
            log.exception("line failed", extra={"fields": {"line": line.strip()[:200]}})
            session.gap("write failed")
            continue
        session.beat(_now() if lines.empty() else read_at)
    # conntrack ended: the session ends at its last beat; a restart opens a new row.
    return written


def _pump(stream: Iterable[str], out: queue.Queue[Item]) -> None:
    """Reader thread (blocking I/O only): queue (line, read time), then None."""
    try:
        for line in stream:
            out.put((line, _now()))
    finally:
        out.put(None)


def run_conntrack(
    engine: Engine,
    s: RegistrySettings,
    max_runs: int | None = None,
    heartbeat_s: float = HEARTBEAT_SECONDS,
) -> None:
    """Run conntrack -E and restart it whenever it exits (max_runs is for tests)."""
    try:
        pruned = coverage_prune(engine)
        if pruned:
            log.info("old coverage rows deleted", extra={"fields": {"rows": pruned}})
    except Exception:
        log.exception("coverage prune failed")
    coverage = conntrack_events_enabled() is not False
    if not coverage:
        log.error(
            "net.netfilter.nf_conntrack_events is 0: conntrack -E sees nothing; "
            "no coverage is recorded until it is 1 (sysctl -w ...=1) and the "
            "registry restarts"
        )
    runs = 0
    while max_runs is None or runs < max_runs:
        runs += 1
        log.info("starting conntrack", extra={"fields": {"argv": CONNTRACK_ARGV}})
        try:
            with subprocess.Popen(
                CONNTRACK_ARGV,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            ) as proc:
                assert proc.stdout is not None
                lines: queue.Queue[Item] = queue.Queue()
                reader = threading.Thread(
                    target=_pump, args=(proc.stdout, lines), daemon=True
                )
                reader.start()
                follow(engine, lines, s, heartbeat_s, coverage)
                reader.join(timeout=1)
            log.warning("conntrack exited", extra={"fields": {"code": proc.returncode}})
        except OSError:
            log.exception("could not start conntrack")
        if max_runs is None or runs < max_runs:
            time.sleep(RESTART_DELAY_SECONDS)


def main(argv: list[str] | None = None) -> None:
    from server.config import setup_logging

    p = argparse.ArgumentParser(prog="python -m server.registry")
    p.add_argument(
        "--conntrack-file", help="replay lines from this file instead of conntrack -E"
    )
    args = p.parse_args(argv)
    setup_logging()
    engine = db.get_engine()
    s = load_registry_settings()
    if args.conntrack_file:
        with open(args.conntrack_file, encoding="utf-8") as f:
            n = process_lines(engine, f, s)
        log.info("file replayed", extra={"fields": {"written": n}})
        return
    run_conntrack(engine, s)


if __name__ == "__main__":
    main()
