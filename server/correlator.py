"""Incident connection <-> gateway connection matching (process: nexus-correlator).

Roadmap: R5 (Gate G1). correlate() exactly as docs/02-CORRELATION.md sections 5.2-5.3:
score >= 1.5, states matched / ambiguous / pending / unmatched, pin() for analysts
(basis: inferred).

Two layers:
1. Pure decision core (correlate, score, pin, ...): no database, no I/O; takes rows as
   arguments and returns nexus_contracts.Correlation, so it is testable with fixtures.
2. Worker (sweep, process_item, run): one simple loop, no threads.
   - Wakes on NOTIFY nexus_incident (nexus-api, incident stored) and nexus_registry
     (nexus-registry, connection inserted), and at least every 60 s (the section 5.3
     "once a minute" retry). It sweeps once on start-up, so a lost NOTIFY or a crash
     loses no work.
   - Work list comes from PostgreSQL: incident connections of the current
     incident_version with no correlation row, plus rows still pending.
   - Candidates come from the section 5.2 SQL (tuple either direction, first_seen
     within +/- T), served by ix_gwconn_fwd / ix_gwconn_rev; candidate_rows() applies
     the same filter again in Python.
   - Writes are upserts on uq_inccorr_item (endpoint, incident, version, connection).
     Only a pending row is ever overwritten: matched (including analyst pins),
     ambiguous and unmatched rows are final for that incident version.
   - One failing item is logged and left for the next sweep; it never stops the loop.
Needs no Linux capabilities.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import time
from collections.abc import Callable, Iterable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any

import psycopg
from sqlalchemy import and_, func, or_, select, text
from sqlalchemy import exc as sa_exc
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import Connection, Engine, make_url

from nexus_contracts import Correlation, GatewayConnection, HostConnection
from server import db

MATCH_TOLERANCE_SECONDS = 5.0  # T default; env MATCH_TOLERANCE_SECONDS (config.py)
PENDING_RETRY_SECONDS = 600.0  # W default; env PENDING_RETRY_SECONDS
SWEEP_INTERVAL_SECONDS = 60.0
NOTIFY_INCIDENT = "nexus_incident"  # sent by nexus-api (server/api.py)
NOTIFY_REGISTRY = "nexus_registry"  # sent by nexus-registry (R4)
STRONG_SCORE = 1.5
CLOCK_OFFSET_THRESHOLD_MS = 250.0

Tuple5 = tuple[str, str, int, str, int]


def parse_utc(value: str) -> datetime:
    """Parse contract timestamps ('...Z'); always returns an aware UTC datetime."""
    dt = datetime.fromisoformat(value)  # 3.11+ accepts "Z"
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def format_utc(dt: datetime) -> str:
    """UTC ISO-8601 with milliseconds and Z (AGENTS.md)."""
    return (
        dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.")
        + f"{dt.microsecond // 1000:03d}Z"
    )


def key(conn: HostConnection) -> Tuple5:
    """Host-reported tuple (section 5.1)."""
    return (conn.protocol, conn.src_ip, conn.src_port, conn.dst_ip, conn.dst_port)


def gw_forward(row: GatewayConnection) -> Tuple5:
    """Conntrack original direction = initiator -> responder."""
    return (
        row.protocol,
        row.orig_src_ip,
        row.orig_src_port,
        row.orig_dst_ip,
        row.orig_dst_port,
    )


def gw_reverse(row: GatewayConnection) -> Tuple5:
    return (
        row.protocol,
        row.orig_dst_ip,
        row.orig_dst_port,
        row.orig_src_ip,
        row.orig_src_port,
    )


def gw_keys(row: GatewayConnection) -> set[Tuple5]:
    return {gw_forward(row), gw_reverse(row)}


def host_time(
    conn: HostConnection, clock_offset_ms: float | None
) -> tuple[datetime, float | None]:
    """Host first_seen on the server clock (section 5.6).

    The offset is applied only when |offset| > 250 ms. Returns (time, applied_offset_ms);
    applied is None when no offset was applied. Sign convention (confirmed in the PR #28
    review): offset_ms = endpoint_clock - server_clock, so
    server_time = endpoint_time - offset_ms. A positive offset means the endpoint clock
    runs ahead.
    """
    t = parse_utc(conn.first_seen_utc)
    if clock_offset_ms is not None and abs(clock_offset_ms) > CLOCK_OFFSET_THRESHOLD_MS:
        return t - timedelta(milliseconds=clock_offset_ms), clock_offset_ms
    return t, None


def direction_consistent(conn: HostConnection, row: GatewayConnection) -> bool:
    """outbound must equal the gateway original direction; inbound must equal the reverse."""
    if conn.direction == "outbound":
        return key(conn) == gw_forward(row)
    if conn.direction == "inbound":
        return key(conn) == gw_reverse(row)
    return False


def endpoint_owns_ip(
    endpoint_id: str, ip: str, endpoint_ips: Mapping[str, Iterable[str]]
) -> bool:
    """endpoint_ips: NEXUS_ENDPOINT_IPS / endpoints.ip_addresses, endpoint_id -> IPs."""
    return ip in set(endpoint_ips.get(endpoint_id, ()))


def local_ip(conn: HostConnection) -> str:
    """The IP that should belong to the reporting endpoint."""
    return conn.src_ip if conn.direction == "outbound" else conn.dst_ip


def candidate_rows(
    conn: HostConnection,
    rows: Iterable[GatewayConnection],
    *,
    t: datetime,
    tolerance_s: float = MATCH_TOLERANCE_SECONDS,
) -> list[GatewayConnection]:
    """Python twin of the section 5.2 SQL: same protocol, tuple in either direction,
    gateway first_seen within [t - T, t + T]."""
    k = key(conn)
    lo, hi = t - timedelta(seconds=tolerance_s), t + timedelta(seconds=tolerance_s)
    return [
        r for r in rows if k in gw_keys(r) and lo <= parse_utc(r.first_seen_utc) <= hi
    ]


def score(
    endpoint_id: str,
    conn: HostConnection,
    row: GatewayConnection,
    *,
    t: datetime,
    endpoint_ips: Mapping[str, Iterable[str]],
    tolerance_s: float = MATCH_TOLERANCE_SECONDS,
) -> float:
    """Section 5.2 score for one candidate (the tuple already matched)."""
    s = 1.0  # tuple match (either direction)
    s += 0.5 if direction_consistent(conn, row) else -0.5
    s += 0.5 if endpoint_owns_ip(endpoint_id, local_ip(conn), endpoint_ips) else -1.0
    dt = abs((parse_utc(row.first_seen_utc) - t).total_seconds())
    s += max(0.0, 0.5 - dt / tolerance_s)
    return s


def correlate(
    endpoint_id: str,
    conn: HostConnection,
    rows: Iterable[GatewayConnection],
    *,
    now: datetime,
    endpoint_ips: Mapping[str, Iterable[str]],
    clock_offset_ms: float | None = None,
    tolerance_s: float = MATCH_TOLERANCE_SECONDS,
    pending_s: float = PENDING_RETRY_SECONDS,
    registry_coverage_ok: bool | None = None,
) -> tuple[Correlation, float | None]:
    """Decide one incident connection (section 5.2). Returns (correlation, applied_offset_ms).

    rows may be the SQL result or any superset; the tuple/time filter is re-applied here.
    Never picks a winner among several strong candidates.

    registry_coverage_ok: True only when the registry is known to have recorded every
    connection for [t - T, t + T] and the other conditions of registry_covers() hold;
    None means unknown, so a final unmatched row never claims a missing record.
    """
    t, applied = host_time(conn, clock_offset_ms)
    scored = [
        (
            score(
                endpoint_id,
                conn,
                r,
                t=t,
                endpoint_ips=endpoint_ips,
                tolerance_s=tolerance_s,
            ),
            r,
        )
        for r in candidate_rows(conn, rows, t=t, tolerance_s=tolerance_s)
    ]
    strong = sorted(
        ((s, r) for s, r in scored if s >= STRONG_SCORE),
        key=lambda sr: (-sr[0], sr[1].gateway_connection_id),
    )
    stamp = format_utc(now)

    if len(strong) == 1:
        s, r = strong[0]
        return (
            Correlation(
                connection_id=conn.connection_id,
                state="matched",
                gateway_connection_id=r.gateway_connection_id,
                score=round(s, 3),
                basis="observed",
                updated_utc=stamp,
            ),
            applied,
        )
    if len(strong) > 1:
        return (
            Correlation(
                connection_id=conn.connection_id,
                state="ambiguous",
                candidates=[
                    {
                        "gateway_connection_id": r.gateway_connection_id,
                        "score": round(s, 3),
                    }
                    for s, r in strong
                ],
                updated_utc=stamp,
            ),
            applied,
        )
    if t > now - timedelta(seconds=pending_s):
        return (
            Correlation(
                connection_id=conn.connection_id, state="pending", updated_utc=stamp
            ),
            applied,
        )
    return unmatched(conn, scored, registry_coverage_ok, stamp), applied


# Notes on final unmatched rows (Correlation.note), from the PR #28 review (MB2).
NOTE_NO_QUALIFYING = (
    "NO_QUALIFYING_GATEWAY_RECORD"  # weak candidates only (score < 1.5)
)
NOTE_NO_RECORD = "NO_GATEWAY_RECORD"  # no candidate, registry coverage known healthy
NOTE_COVERAGE_UNKNOWN = "REGISTRY_COVERAGE_UNKNOWN"  # no candidate, coverage not known


def unmatched(
    conn: HostConnection,
    scored: list[tuple[float, GatewayConnection]],
    registry_coverage_ok: bool | None,
    stamp: str,
) -> Correlation:
    """Final unmatched row that says why, so the three cases never look the same.

    Weak candidates prove the registry saw the tuple, so they are listed with their
    scores whatever the coverage. NO_GATEWAY_RECORD is used only when coverage is known.
    """
    if scored:
        weak = sorted(scored, key=lambda sr: (-sr[0], sr[1].gateway_connection_id))
        return Correlation(
            connection_id=conn.connection_id,
            state="unmatched",
            candidates=[
                {"gateway_connection_id": r.gateway_connection_id, "score": round(s, 3)}
                for s, r in weak
            ],
            note=NOTE_NO_QUALIFYING,
            updated_utc=stamp,
        )
    note = NOTE_NO_RECORD if registry_coverage_ok is True else NOTE_COVERAGE_UNKNOWN
    return Correlation(
        connection_id=conn.connection_id,
        state="unmatched",
        note=note,
        updated_utc=stamp,
    )


def pin(
    connection_id: str,
    gateway_connection_id: str,
    *,
    now: datetime,
    note: str | None = None,
    score: float | None = None,
) -> Correlation:
    """Analyst picks one candidate by hand: matched, basis inferred (section 5.3)."""
    return Correlation(
        connection_id=connection_id,
        state="matched",
        gateway_connection_id=gateway_connection_id,
        score=score,
        basis="inferred",
        note=note or "analyst pinned",
        updated_utc=format_utc(now),
    )


PIN_NOTE_PREFIX = "analyst pinned"
_CARRIED = re.compile(r" \[carried from v\d+\]$")


def carry_pin(
    corr: Correlation,
    prev_version: int,
    prev_gateway_connection_id: str,
    prev_note: str,
) -> Correlation | None:
    """Carry an analyst pin of an older incident version to this one (Anas P6).

    Only an ambiguous result whose stored candidates still contain the pinned gateway
    connection is carried. That is the only check: the new version may also have
    candidates the analyst never saw. A single strong candidate (matched), pending or
    unmatched is left as the correlator decided it. The note keeps the analyst's words
    and names the version the analyst originally pinned (prev_version for a fresh pin;
    an already carried note keeps its original version).
    """
    if corr.state != "ambiguous":
        return None
    chosen = next(
        (
            c
            for c in corr.candidates
            if c.get("gateway_connection_id") == prev_gateway_connection_id
        ),
        None,
    )
    if chosen is None:
        return None
    if _CARRIED.search(prev_note):
        note = prev_note  # already carried: keep the originally pinned version
    else:
        note = prev_note + f" [carried from v{prev_version}]"
    return corr.model_copy(
        update={
            "state": "matched",
            "gateway_connection_id": prev_gateway_connection_id,
            "score": chosen.get("score"),
            "basis": "inferred",
            "note": note,
        }
    )


# ---------------------------------------------------------------- worker (DB layer)
log = logging.getLogger("nexus.correlator")


def _iso(v: datetime | None) -> str | None:
    return format_utc(v) if v is not None else None


def gateway_row_to_model(row: Any) -> GatewayConnection:
    """A gateway_connections row as the contract model (only what correlate() reads)."""
    return GatewayConnection.model_validate(
        {
            "gateway_connection_id": row.gateway_connection_id,
            "protocol": row.protocol,
            "orig_src_ip": str(row.orig_src_ip),
            "orig_src_port": row.orig_src_port,
            "orig_dst_ip": str(row.orig_dst_ip),
            "orig_dst_port": row.orig_dst_port,
            "first_seen_utc": format_utc(row.first_seen_utc),
            "last_seen_utc": _iso(row.last_seen_utc),
            "state": row.state,
            "scope": row.scope,
        }
    )


def find_candidates(
    conn: Connection, hc: HostConnection, t: datetime, tolerance_s: float
) -> list[GatewayConnection]:
    """The section 5.2 query: same protocol, tuple in either direction, first_seen within t +/- T."""
    g = db.gateway_connections
    lo, hi = t - timedelta(seconds=tolerance_s), t + timedelta(seconds=tolerance_s)
    fwd = and_(
        g.c.orig_src_ip == hc.src_ip,
        g.c.orig_src_port == hc.src_port,
        g.c.orig_dst_ip == hc.dst_ip,
        g.c.orig_dst_port == hc.dst_port,
    )
    rev = and_(
        g.c.orig_src_ip == hc.dst_ip,
        g.c.orig_src_port == hc.dst_port,
        g.c.orig_dst_ip == hc.src_ip,
        g.c.orig_dst_port == hc.src_port,
    )
    rows = conn.execute(
        select(g)
        .where(
            g.c.protocol == hc.protocol,
            or_(fwd, rev),
            g.c.first_seen_utc.between(lo, hi),
        )
        .order_by(g.c.gateway_connection_id)
    ).all()
    return [gateway_row_to_model(r) for r in rows]


def work_items(conn: Connection) -> list[Any]:
    """Incident connections of the current version with no correlation row, or a pending one."""
    ic, inc, corr, ep = (
        db.incident_connections,
        db.incidents,
        db.incident_correlations,
        db.endpoints,
    )
    j = (
        ic.join(
            inc,
            and_(
                inc.c.endpoint_id == ic.c.endpoint_id,
                inc.c.incident_id == ic.c.incident_id,
            ),
        )
        .outerjoin(
            corr,
            and_(
                corr.c.endpoint_id == ic.c.endpoint_id,
                corr.c.incident_id == ic.c.incident_id,
                corr.c.incident_version == inc.c.incident_version,
                corr.c.connection_id == ic.c.connection_id,
            ),
        )
        .outerjoin(ep, ep.c.endpoint_id == ic.c.endpoint_id)
    )
    return conn.execute(
        select(
            ic.c.endpoint_id,
            ic.c.incident_id,
            ic.c.connection_id,
            inc.c.incident_version,
            ep.c.ip_addresses,
            ep.c.clock_offset_ms,
            corr.c.state.label("current_state"),
        )
        .select_from(j)
        .where(or_(corr.c.id.is_(None), corr.c.state == "pending"))
        .order_by(ic.c.endpoint_id, ic.c.incident_id, ic.c.connection_id)
    ).all()


def host_connection(conn: Connection, item: Any) -> HostConnection | None:
    """The connection as the endpoint reported it, from the stored document (verbatim)."""
    inc = db.incidents
    row = conn.execute(
        select(inc.c.document, inc.c.incident_version).where(
            inc.c.endpoint_id == item.endpoint_id, inc.c.incident_id == item.incident_id
        )
    ).first()
    if row is None or row.incident_version != item.incident_version:
        return None  # a newer version arrived meanwhile; its own item will run
    for c in row.document.get("connections", []):
        if c.get("connection_id") == item.connection_id:
            return HostConnection.model_validate(c)
    return None


def write_correlation(
    conn: Connection, item: Any, corr: Correlation, applied_ms: float | None
) -> bool:
    """Idempotent upsert. A pending result never overwrites anything; a final result
    overwrites only a pending row. Returns True when a row was inserted or changed."""
    t = db.incident_correlations
    values = {
        "endpoint_id": item.endpoint_id,
        "incident_id": item.incident_id,
        "incident_version": item.incident_version,
        "connection_id": corr.connection_id,
        "gateway_connection_id": corr.gateway_connection_id,
        "state": corr.state,
        "score": corr.score,
        "candidates": corr.candidates,
        "clock_offset_applied_ms": applied_ms,
        "updated_utc": parse_utc(corr.updated_utc) if corr.updated_utc else None,
        "basis": corr.basis,
        "note": corr.note,
    }
    stmt = pg_insert(t).values(**values)
    key = [t.c.endpoint_id, t.c.incident_id, t.c.incident_version, t.c.connection_id]
    if corr.state == "pending":
        stmt = stmt.on_conflict_do_nothing(index_elements=key)
    else:
        ex = stmt.excluded
        stmt = stmt.on_conflict_do_update(
            index_elements=key,
            set_={
                k: ex[k]
                for k in values
                if k
                not in (
                    "endpoint_id",
                    "incident_id",
                    "incident_version",
                    "connection_id",
                )
            },
            where=t.c.state == "pending",
        )
    return conn.execute(stmt.returning(t.c.id)).first() is not None


def _tuple_clause(g: Any, hc: HostConnection) -> Any:
    fwd = and_(
        g.c.orig_src_ip == hc.src_ip,
        g.c.orig_src_port == hc.src_port,
        g.c.orig_dst_ip == hc.dst_ip,
        g.c.orig_dst_port == hc.dst_port,
    )
    rev = and_(
        g.c.orig_src_ip == hc.dst_ip,
        g.c.orig_src_port == hc.dst_port,
        g.c.orig_dst_ip == hc.src_ip,
        g.c.orig_dst_port == hc.src_port,
    )
    return and_(g.c.protocol == hc.protocol, or_(fwd, rev))


def previous_pin(conn: Connection, item: Any, connection_id: str) -> Any | None:
    """The newest older non-pending version's row for this connection, if it is an
    analyst pin. Pending rows are skipped, so a version replaced before the correlator
    decided it does not hide the pin of the version before it."""
    ic = db.incident_correlations
    row = conn.execute(
        select(
            ic.c.incident_version,
            ic.c.state,
            ic.c.basis,
            ic.c.gateway_connection_id,
            ic.c.note,
        )
        .where(
            ic.c.endpoint_id == item.endpoint_id,
            ic.c.incident_id == item.incident_id,
            ic.c.connection_id == connection_id,
            ic.c.incident_version < item.incident_version,
            ic.c.state != "pending",
        )
        .order_by(ic.c.incident_version.desc())
        .limit(1)
    ).first()
    if (
        row is not None
        and row.state == "matched"
        and row.basis == "inferred"
        and row.gateway_connection_id
        and (row.note or "").startswith(PIN_NOTE_PREFIX)
    ):
        return row
    return None


def _is_ipv4(*ips: str) -> bool:
    try:
        return all(ipaddress.ip_address(ip).version == 4 for ip in ips)
    except ValueError:
        return False


def registry_covers(
    conn: Connection,
    hc: HostConnection,
    t: datetime,
    tolerance_s: float,
    clock_offset_ms: float | None,
) -> bool | None:
    """True only when "no record" can be claimed for this connection (Anas P1).

    All of: the endpoint clock offset is known (else t may be in the wrong place); the
    tuple is IPv4 (the registry skips IPv6); one unbroken registry session covers
    [t - T, t + T]; and no row with this tuple, either direction, was open during that
    window (conntrack sends NEW once, so a reused tuple has no candidate near t).
    None (never False) otherwise. Even True does not prove that no packet reached the
    gateway: a connection whose first packet the gateway drops has no record either.
    """
    if clock_offset_ms is None or not _is_ipv4(hc.src_ip, hc.dst_ip):
        return None
    rc = db.registry_coverage
    g = db.gateway_connections
    span = timedelta(seconds=tolerance_s)
    lo, hi = t - span, t + span
    covered = conn.execute(
        select(rc.c.session_id)
        .where(rc.c.started_utc <= lo, rc.c.alive_utc >= hi)
        .limit(1)
    ).first()
    if covered is None:
        return None
    open_row = conn.execute(
        select(g.c.gateway_connection_id)
        .where(
            _tuple_clause(g, hc),
            g.c.first_seen_utc <= hi,
            or_(g.c.last_seen_utc.is_(None), g.c.last_seen_utc >= lo),
        )
        .limit(1)
    ).first()
    return True if open_row is None else None


def process_item(
    engine: Engine,
    item: Any,
    *,
    now: datetime,
    tolerance_s: float,
    pending_s: float,
    endpoint_ips: Mapping[str, Iterable[str]],
) -> Correlation | None:
    """Correlate one incident connection in its own transaction."""
    with engine.begin() as conn:
        hc = host_connection(conn, item)
        if hc is None:
            return None
        t, _ = host_time(hc, item.clock_offset_ms)
        rows = find_candidates(conn, hc, t, tolerance_s)
        ips = {
            item.endpoint_id: set(item.ip_addresses or ())
            | set(endpoint_ips.get(item.endpoint_id, ()))
        }
        corr, applied = correlate(
            item.endpoint_id,
            hc,
            rows,
            now=now,
            endpoint_ips=ips,
            clock_offset_ms=item.clock_offset_ms,
            tolerance_s=tolerance_s,
            pending_s=pending_s,
            registry_coverage_ok=registry_covers(
                conn, hc, t, tolerance_s, item.clock_offset_ms
            ),
        )
        if corr.state == "ambiguous":
            prev = previous_pin(conn, item, hc.connection_id)
            if prev is not None:
                corr = (
                    carry_pin(
                        corr,
                        prev.incident_version,
                        prev.gateway_connection_id,
                        prev.note,
                    )
                    or corr
                )
        changed = write_correlation(conn, item, corr, applied)
        linked = 0
        if changed and corr.state == "matched" and corr.gateway_connection_id:
            # 02-CORRELATION section 5.4 step 2: a network alert raised before this match
            # gets the incident now. Same lock as nexus-flows, so an alert committed by
            # either side in the meantime is never missed.
            db.lock_connection(conn, corr.gateway_connection_id)
            linked = db.link_alerts(conn, corr.gateway_connection_id, item.incident_id)
        if changed:
            # Live dashboard update (SSE incident.updated), every state including the first
            # pending; a sweep that changes nothing sends nothing.
            db.publish_event(
                conn,
                "incident.updated",
                item.incident_id,
                {
                    "connection_id": corr.connection_id,
                    "correlation": corr.state,
                    "gateway_connection_id": corr.gateway_connection_id,
                    "alerts_linked": linked if corr.state == "matched" else None,
                },
            )
    if changed:
        log.info(
            "correlation %s",
            corr.state,
            extra={
                "fields": {
                    "endpoint_id": item.endpoint_id,
                    "incident_id": item.incident_id,
                    "incident_version": item.incident_version,
                    "connection_id": hc.connection_id,
                    "state": corr.state,
                    "gateway_connection_id": corr.gateway_connection_id,
                    "score": corr.score,
                    "alerts_linked": linked,
                }
            },
        )
    return corr


def sweep(
    engine: Engine,
    *,
    now: datetime | None = None,
    tolerance_s: float = MATCH_TOLERANCE_SECONDS,
    pending_s: float = PENDING_RETRY_SECONDS,
    endpoint_ips: Mapping[str, Iterable[str]] | None = None,
) -> dict[str, int]:
    """One pass over the work list. Returns counts per resulting state (plus 'error')."""
    now = now or datetime.now(UTC)
    with engine.connect() as conn:
        items = work_items(conn)
    counts: dict[str, int] = {}
    for item in items:
        try:
            corr = process_item(
                engine,
                item,
                now=now,
                tolerance_s=tolerance_s,
                pending_s=pending_s,
                endpoint_ips=endpoint_ips or {},
            )
            state = corr.state if corr else "skipped"
        except Exception:  # one bad item never stops the loop
            log.exception(
                "correlation failed",
                extra={
                    "fields": {
                        "incident_id": item.incident_id,
                        "connection_id": item.connection_id,
                    }
                },
            )
            state = "error"
        counts[state] = counts.get(state, 0) + 1
    return counts


def _psycopg_dsn(sqlalchemy_url: str) -> str:
    return (
        make_url(sqlalchemy_url)
        .set(drivername="postgresql")
        .render_as_string(hide_password=False)
    )


def wait_for_notify(listener: psycopg.Connection, timeout_s: float) -> int:
    """Block until a NOTIFY arrives or timeout_s passes; then drain the burst. Returns count."""
    n = sum(1 for _ in listener.notifies(timeout=timeout_s, stop_after=1))
    if n:
        n += sum(
            1 for _ in listener.notifies(timeout=0.2)
        )  # coalesce a burst into one sweep
    return n


# Errors that mean "the database went away", not "this item is bad".
DB_DOWN_ERRORS: tuple[type[BaseException], ...] = (
    psycopg.OperationalError,
    psycopg.InterfaceError,
    sa_exc.OperationalError,
    sa_exc.InterfaceError,
)
RECONNECT_MAX_SECONDS = 30.0
_sleep = time.sleep  # tests replace this


class StartupCheckError(RuntimeError):
    """The database cannot be used safely by this worker."""


def startup_checks(engine: Engine, settings: Any) -> None:
    """Refuse to start without uq_inccorr_item; warn when no endpoint IP is known.

    Without the unique key, a sweep and a NOTIFY can write two rows for one item
    (server/README.md has the one-line ALTER for databases created before it existed).
    Without any endpoint IP, every candidate gets -1 for the local IP and nothing matches.
    """
    with engine.connect() as conn:
        has_key = conn.execute(
            text(
                "SELECT 1 FROM pg_constraint "
                "WHERE conname = 'uq_inccorr_item' "
                "AND conrelid = to_regclass('incident_correlations')"
            )
        ).first()
        has_cov = conn.execute(
            text("SELECT to_regclass('registry_coverage') IS NOT NULL")
        ).scalar_one()
        if not has_cov:
            raise StartupCheckError(
                "table registry_coverage is missing; run "
                "python -m server.manage init-db once, then start again"
            )
        if has_key is None:
            raise StartupCheckError(
                "incident_correlations has no uq_inccorr_item unique key; "
                "run the ALTER TABLE in server/README.md, then start again"
            )
        db_ips = conn.execute(
            select(func.count())
            .select_from(db.endpoints)
            .where(func.cardinality(db.endpoints.c.ip_addresses) > 0)
        ).scalar_one()
    if not settings.endpoint_ips and not db_ips:
        log.warning(
            "no endpoint IPs known: set NEXUS_ENDPOINT_IPS, or nothing can match",
            extra={"fields": {"env_endpoints": 0, "db_endpoints_with_ips": 0}},
        )


def checked_startup(
    engine: Engine, settings: Any, max_attempts: int | None = None
) -> None:
    """startup_checks(), waiting for PostgreSQL if it is not up yet (boot order).

    A failed check (missing uq_inccorr_item) exits with code 1 at once; an unreachable
    database is retried with the same 1, 2, 4 ... 30 s backoff as run().
    """
    delay = 1.0
    attempts = 0
    while True:
        attempts += 1
        try:
            startup_checks(engine, settings)
            return
        except StartupCheckError as e:
            log.error("start-up check failed", extra={"fields": {"reason": str(e)}})
            raise SystemExit(1) from None
        except DB_DOWN_ERRORS as e:
            engine.dispose()
            if max_attempts is not None and attempts >= max_attempts:
                raise
            log.warning(
                "database unavailable at start-up, retrying",
                extra={"fields": {"error": type(e).__name__, "retry_s": delay}},
            )
            _sleep(delay)
            delay = min(delay * 2, RECONNECT_MAX_SECONDS)


def _serve(
    engine: Engine,
    settings: Any,
    loops_left: int | None,
    on_sweep: Callable[[], None] | None = None,
) -> int:
    """One database session: LISTEN, then sweep and wait until loops_left is used up.

    Returns the number of loops done. Raises one of DB_DOWN_ERRORS when the database
    goes away; run() then reconnects.
    """
    listener = psycopg.connect(_psycopg_dsn(settings.db_url), autocommit=True)
    done = 0
    try:
        listener.execute(f"LISTEN {NOTIFY_INCIDENT}")
        listener.execute(f"LISTEN {NOTIFY_REGISTRY}")
        log.info(
            "correlator listening",
            extra={"fields": {"channels": [NOTIFY_INCIDENT, NOTIFY_REGISTRY]}},
        )
        while loops_left is None or done < loops_left:
            started = time.monotonic()
            counts = sweep(
                engine,
                tolerance_s=settings.match_tolerance_s,
                pending_s=settings.pending_retry_s,
                endpoint_ips=settings.endpoint_ips,
            )
            if counts:
                log.info(
                    "sweep done",
                    extra={
                        "fields": {
                            "counts": counts,
                            "ms": int((time.monotonic() - started) * 1000),
                        }
                    },
                )
            done += 1
            if on_sweep is not None:
                on_sweep()  # a completed sweep: the database is back, reset backoff
            if loops_left is not None and done >= loops_left:
                break
            wait_for_notify(listener, SWEEP_INTERVAL_SECONDS)
    finally:
        try:
            listener.close()
        except psycopg.Error:  # closing a dead connection must not hide the real error
            log.debug("listener close failed")
    return done


def run(engine: Engine, settings: Any, *, max_loops: int | None = None) -> None:
    """The nexus-correlator process: sweep, wait for NOTIFY or 60 s, repeat.

    A database outage (restart, network) does not end the process: it logs, waits
    1, 2, 4 ... up to 30 s and reconnects; the first sweep after reconnecting catches up
    on everything that arrived meanwhile. A failed attempt counts as one loop (tests).
    """
    loops = 0
    delay = 1.0

    def reset() -> None:
        nonlocal delay
        delay = 1.0

    while max_loops is None or loops < max_loops:
        left = None if max_loops is None else max_loops - loops
        try:
            loops += _serve(engine, settings, left, on_sweep=reset)
        except DB_DOWN_ERRORS as e:
            loops += 1
            engine.dispose()  # drop pooled connections to the old server
            log.warning(
                "database unavailable, reconnecting",
                extra={"fields": {"error": type(e).__name__, "retry_s": delay}},
            )
            if max_loops is not None and loops >= max_loops:
                break
            _sleep(delay)
            delay = min(delay * 2, RECONNECT_MAX_SECONDS)


def main() -> None:
    from server.config import load_settings, setup_logging

    setup_logging()
    settings = load_settings()
    engine = db.get_engine(settings.db_url)
    checked_startup(engine, settings)
    run(engine, settings)


if __name__ == "__main__":
    main()
