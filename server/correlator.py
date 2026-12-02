"""Incident connection <-> gateway connection matching (process: nexus-correlator).

Roadmap: R5 (Gate G1). correlate() exactly as docs/02-CORRELATION.md sections 5.2-5.3:
score >= 1.5, states matched / ambiguous / pending / unmatched, pin() for analysts
(basis: inferred).

This file currently holds the pure decision core: no database, no I/O. Every function
takes the rows it needs as arguments and returns contract objects (nexus_contracts
Correlation / Gap), so it is fully testable with the fixtures.

Worker loop (TODO, needs R2 db.py; plain asyncio loop, no thread pool):
- Wakes on NOTIFY from nexus-api (incident stored) and nexus-registry (connection
  inserted), and on a 60 s timer (the section 5.3 "once a minute" retry).
- Work list comes from PostgreSQL, not memory: incident connections of the current
  incident_version with no correlation row, plus rows in state pending.
- Candidate rows come from the section 5.2 SQL (tuple either direction, first_seen
  within +/- T) using the two composite indexes; candidate_rows() below applies the
  same filter in Python so the decision is identical with or without the SQL.
- On start-up it runs the same sweep, so nothing is lost if any process crashed.
- Writes are idempotent (one row per endpoint/incident/version/connection), so a
  retry after a crash cannot duplicate results. One failing item is logged and left
  for the next sweep; it does not stop the loop.
Needs no Linux capabilities.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime, timedelta

from nexus_contracts import Correlation, Gap, GatewayConnection, HostConnection

MATCH_TOLERANCE_SECONDS = 5.0  # T, env MATCH_TOLERANCE_SECONDS (wired in config.py, R2)
PENDING_RETRY_SECONDS = 600.0  # W, env PENDING_RETRY_SECONDS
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
    applied is None when no offset was applied. Sign convention: offset_ms = host clock
    minus server clock, so server_time = host_time - offset.
    TODO(R3): confirm the sign with Anas when the heartbeat sender is implemented.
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
) -> tuple[Correlation, float | None]:
    """Decide one incident connection (section 5.2). Returns (correlation, applied_offset_ms).

    rows may be the SQL result or any superset; the tuple/time filter is re-applied here.
    Never picks a winner among several strong candidates.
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
    return (
        Correlation(
            connection_id=conn.connection_id, state="unmatched", updated_utc=stamp
        ),
        applied,
    )


def no_gateway_record_gap(conn: HostConnection) -> Gap:
    """Gap recorded when a connection ends unmatched (section 5.3)."""
    return Gap(
        code="NO_GATEWAY_RECORD",
        message=(
            f"No gateway connection record matched {conn.protocol} {conn.src_ip}:{conn.src_port} -> "
            f"{conn.dst_ip}:{conn.dst_port} within the pending window."
        ),
        related=[conn.connection_id],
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
