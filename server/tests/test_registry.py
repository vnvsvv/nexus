"""Tests for server/registry.py (R4) on synthetic conntrack lines.

The L1 lines below carry the times of contracts/fixtures/gateway_connection_example.json
(1794738606.012345 = 2026-11-15T10:30:06.012Z).
"""

from __future__ import annotations

import io
import subprocess
from typing import Any

import pytest
from conftest import load_fixture, requires_db
from sqlalchemy import Engine, select

from nexus_contracts import GatewayConnection
from server import db, registry

L1_NEW = (
    "[1794738606.012345]     [NEW] ipv4     2 tcp      6 120 SYN_SENT "
    "src=192.168.10.10 dst=192.168.20.10 sport=51542 dport=8443 [UNREPLIED] "
    "src=192.168.20.10 dst=192.168.10.10 sport=8443 dport=51542"
)
L1_DESTROY = (
    "[1794738608.100001] [DESTROY] ipv4     2 tcp      6 "
    "src=192.168.10.10 dst=192.168.20.10 sport=51542 dport=8443 packets=9 bytes=1812 "
    "src=192.168.20.10 dst=192.168.10.10 sport=8443 dport=51542 packets=7 bytes=614 "
    "[ASSURED] delta-time=2"
)
UDP_NEW = (
    "[1794738610.500000]     [NEW] ipv4     2 udp      17 30 "
    "src=192.168.20.10 dst=192.168.10.10 sport=40000 dport=9999 [UNREPLIED] "
    "src=192.168.10.10 dst=192.168.20.10 sport=9999 dport=40000"
)
ICMP_NEW = (
    "[1794738611.000001]     [NEW] ipv4     2 icmp     1 30 "
    "src=192.168.10.10 dst=192.168.20.10 type=8 code=0 id=7 [UNREPLIED] "
    "src=192.168.20.10 dst=192.168.10.10 type=0 code=0 id=7"
)
DNS_TO_GATEWAY = (
    "[1794738612.000000]     [NEW] ipv4     2 udp      17 30 "
    "src=192.168.10.10 dst=192.168.10.1 sport=53000 dport=53 [UNREPLIED] "
    "src=192.168.10.1 dst=192.168.10.10 sport=53 dport=53000"
)
IPV6_NEW = (
    "[1794738613.000000]     [NEW] ipv6     10 tcp      6 120 SYN_SENT "
    "src=fd00::10 dst=fd00::20 sport=1 dport=2 [UNREPLIED] src=fd00::20 dst=fd00::10 sport=2 dport=1"
)

GATEWAY_ORIGINATED = (
    "[1794738614.000000]     [NEW] ipv4     2 udp      17 30 "
    "src=192.168.10.1 dst=192.168.10.10 sport=123 dport=123 [UNREPLIED] "
    "src=192.168.10.10 dst=192.168.10.1 sport=123 dport=123"
)
LOOPBACK_NEW = (
    "[1794738615.000000]     [NEW] ipv4     2 tcp      6 120 SYN_SENT "
    "src=127.0.0.1 dst=127.0.0.1 sport=53400 dport=5432 [UNREPLIED] "
    "src=127.0.0.1 dst=127.0.0.1 sport=5432 dport=53400"
)
LOOPBACK_DESTROY = (
    "[1794738616.000000] [DESTROY] ipv4     2 tcp      6 "
    "src=127.0.0.1 dst=127.0.0.1 sport=53400 dport=5432 packets=5 bytes=400 "
    "src=127.0.0.1 dst=127.0.0.1 sport=5432 dport=53400 packets=5 bytes=500 [ASSURED]"
)
TS_OVERFLOW = L1_NEW.replace("1794738606.012345", "99999999999999999999.0")

S = registry.load_registry_settings({})  # lab defaults


def _expected_fixture() -> dict[str, Any]:
    fx = load_fixture("gateway_connection_example.json")
    fx.pop("gateway_connection_id")
    fx.pop("flow_ids")  # linked by gateway_flows (R6), not by the registry
    return fx


# ---------- parsing ----------
def test_parse_tcp_new() -> None:
    ev = registry.parse_line(L1_NEW)
    assert ev is not None
    assert (ev.event, ev.protocol) == ("NEW", "TCP")
    assert (ev.src_ip, ev.src_port, ev.dst_ip, ev.dst_port) == (
        "192.168.10.10",
        51542,
        "192.168.20.10",
        8443,
    )
    assert db.iso_utc(ev.ts) == "2026-11-15T10:30:06.012Z"
    assert ev.ts.microsecond == 12345  # exact, no float rounding
    assert ev.packets_orig is None and ev.bytes_reply is None


def test_parse_tcp_destroy_counters_by_direction() -> None:
    ev = registry.parse_line(L1_DESTROY)
    assert ev is not None and ev.event == "DESTROY"
    assert (ev.packets_orig, ev.bytes_orig, ev.packets_reply, ev.bytes_reply) == (
        9,
        1812,
        7,
        614,
    )
    assert db.iso_utc(ev.ts) == "2026-11-15T10:30:08.100Z"


def test_parse_udp_without_tcp_state() -> None:
    ev = registry.parse_line(UDP_NEW)
    assert ev is not None
    assert (ev.protocol, ev.src_ip, ev.src_port, ev.dst_port) == (
        "UDP",
        "192.168.20.10",
        40000,
        9999,
    )


def test_parse_icmp_has_zero_ports() -> None:
    ev = registry.parse_line(ICMP_NEW)
    assert ev is not None
    assert (ev.protocol, ev.src_port, ev.dst_port) == ("ICMP", 0, 0)


@pytest.mark.parametrize(
    "line",
    [
        IPV6_NEW,
        "",
        "garbage",
        "[1794738606.0] [NEW] ipv4 2 gre 47 30 src=1.1.1.1 dst=2.2.2.2",
        "[1794738606.0] [NEW] ipv4 2 tcp 6 120 SYN_SENT sport=1 dport=2",
    ],
)
def test_unusable_lines_return_none(line: str) -> None:
    assert registry.parse_line(line) is None


# ---------- mapping ----------
def test_new_connection_is_a_valid_contract_object() -> None:
    ev = registry.parse_line(L1_NEW)
    assert ev is not None
    conn = registry.new_connection(ev, S)
    GatewayConnection.model_validate(conn.model_dump(exclude_none=True))
    assert conn.state == "new" and conn.scope == "routed"
    assert conn.ingress_interface == "ens-lin"
    assert (conn.src_endpoint_id, conn.dst_endpoint_id) == (
        "linux-vm-01",
        "windows-vm-01",
    )


def test_new_plus_destroy_equals_fixture() -> None:
    new, destroy = registry.parse_line(L1_NEW), registry.parse_line(L1_DESTROY)
    assert new is not None and destroy is not None
    d = registry.new_connection(new, S).model_dump(exclude_none=True)
    d.update(registry.closed_fields(destroy))
    d.pop("gateway_connection_id")
    d.pop("flow_ids")
    GatewayConnection.model_validate({**d, "gateway_connection_id": "x"})
    assert d == _expected_fixture()


def test_windows_side_ingress_and_unknown_ip() -> None:
    ev = registry.parse_line(UDP_NEW)
    assert ev is not None
    conn = registry.new_connection(ev, S)
    assert conn.ingress_interface == "ens-win"
    assert conn.src_endpoint_id == "windows-vm-01"
    assert registry.ingress_interface("8.8.8.8", S) is None


def test_gateway_ip_means_gateway_internal() -> None:
    ev = registry.parse_line(DNS_TO_GATEWAY)
    assert ev is not None
    conn = registry.new_connection(ev, S)
    assert conn.scope == "gateway-internal"
    assert conn.dst_endpoint_id is None


def test_timestamp_overflow_returns_none() -> None:
    # regression (Anas, PR #22): used to raise OverflowError out of parse_line
    assert registry.parse_line(TS_OVERFLOW) is None


def test_gateway_originated_has_no_ingress_interface() -> None:
    # regression (Anas, PR #22): was the interface of the gateway's own source IP
    ev = registry.parse_line(GATEWAY_ORIGINATED)
    assert ev is not None
    conn = registry.new_connection(ev, S)
    assert conn.ingress_interface is None
    assert conn.scope == "gateway-internal"
    # traffic *to* the gateway did arrive on an interface
    to_gw = registry.parse_line(DNS_TO_GATEWAY)
    assert to_gw is not None
    assert registry.new_connection(to_gw, S).ingress_interface == "ens-lin"


def test_parse_failure_does_not_stop_the_loop(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # regression (Anas, PR #22): parse_line was outside the per-line guard
    real = registry.parse_line

    def flaky(line: str) -> registry.ConntrackEvent | None:
        if "boom" in line:
            raise ValueError("unexpected parser failure")
        return real(line)

    handled: list[str] = []
    monkeypatch.setattr(registry, "parse_line", flaky)
    monkeypatch.setattr(
        registry, "handle", lambda _e, ev, _s: handled.append(ev.protocol) or "id"
    )
    n = registry.process_lines(
        None, [L1_NEW, "boom", TS_OVERFLOW, UDP_NEW], S  # type: ignore[arg-type]
    )
    assert n == 2
    assert handled == ["TCP", "UDP"]


def test_connection_id_is_stable_and_time_sensitive() -> None:
    a, b = registry.parse_line(L1_NEW), registry.parse_line(L1_NEW)
    later = registry.parse_line(L1_NEW.replace("1794738606.012345", "1794738700.0"))
    assert a and b and later
    assert registry.connection_id(a) == registry.connection_id(b)
    assert registry.connection_id(a) != registry.connection_id(later)
    assert registry.connection_id(a).startswith("gw:conn-")


def test_settings_from_env() -> None:
    s = registry.load_registry_settings(
        {
            "NEXUS_ENDPOINT_IPS": "a:10.0.0.5",
            "NEXUS_GATEWAY_IPS": "10.0.0.1",
            "NEXUS_INTERFACE_SUBNETS": "eth1:10.0.0.0/24",
        }
    )
    assert s.endpoint_ips == {"10.0.0.5": "a"}
    assert s.gateway_ips == frozenset({"10.0.0.1"})
    assert registry.ingress_interface("10.0.0.5", s) == "eth1"


# ---------- conntrack subprocess ----------
def test_conntrack_argv_is_a_fixed_list() -> None:
    assert registry.CONNTRACK_ARGV == [
        "conntrack",
        "-E",
        "-e",
        "NEW,DESTROY",
        "-o",
        "timestamp,extended",
    ]


def test_run_conntrack_restarts_and_never_uses_a_shell(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls: list[tuple[Any, dict[str, Any]]] = []
    seen: list[str] = []

    class FakePopen:
        returncode = 1

        def __init__(self, argv: Any, **kw: Any) -> None:
            calls.append((argv, kw))
            self.stdout = io.StringIO(L1_NEW + "\n")

        def __enter__(self) -> FakePopen:  # noqa: PYI034
            return self

        def __exit__(self, *a: object) -> None:
            return None

    def fake_follow(_e: Any, q: Any, _s: Any, _hb: float, _cov: bool) -> int:
        while (item := q.get(timeout=5)) is not None:
            seen.append(item[0])
        return 0

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    monkeypatch.setattr(registry.time, "sleep", lambda _s: None)
    monkeypatch.setattr(registry, "follow", fake_follow)
    monkeypatch.setattr(registry, "coverage_prune", lambda _e: 0)
    registry.run_conntrack(None, S, max_runs=2)  # type: ignore[arg-type]
    assert len(calls) == 2  # restarted after exit
    for argv, kw in calls:
        assert argv == registry.CONNTRACK_ARGV
        assert not kw.get("shell")
        assert kw.get("stderr") is subprocess.STDOUT  # warnings reach follow()
    assert len(seen) == 2


def test_is_event_line() -> None:
    assert registry.is_event_line(L1_NEW)
    assert registry.is_event_line(IPV6_NEW)  # skipped later, but not a gap
    assert registry.is_event_line(
        "[1794738617.000000]     [NEW] ipv4     2 igmp     2 600 src=192.168.10.10 "
        "dst=224.0.0.22 [UNREPLIED] src=224.0.0.22 dst=192.168.10.10"
    )  # a protocol the parser skips is not a gap
    assert not registry.is_event_line(
        "conntrack v1.4.8 (conntrack-tools): WARNING: We have hit ENOBUFS! We are"
    )


# ---------- real PostgreSQL ----------
def _rows(engine: Engine) -> list[dict[str, Any]]:
    t = db.gateway_connections
    with engine.connect() as c:
        rows = c.execute(select(t).order_by(t.c.first_seen_utc)).mappings().all()
    out = []
    for r in rows:
        d = {k: v for k, v in r.items() if v is not None}
        for k in ("orig_src_ip", "orig_dst_ip"):
            d[k] = str(d[k])
        for k in ("first_seen_utc", "last_seen_utc"):
            if k in d:
                d[k] = db.iso_utc(d[k])
        out.append(d)
    return out


@requires_db
def test_db_new_then_destroy_matches_fixture(engine: Engine) -> None:
    n = registry.process_lines(engine, [L1_NEW, L1_DESTROY], S)
    assert n == 2
    [row] = _rows(engine)
    GatewayConnection.model_validate(row)
    row.pop("gateway_connection_id")
    assert row == _expected_fixture()


@requires_db
def test_db_new_sends_notify(engine: Engine) -> None:
    with engine.connect() as listener:
        raw = listener.connection.driver_connection
        raw.autocommit = True
        raw.execute(f"LISTEN {registry.NOTIFY_CONNECTION}")
        try:
            registry.process_lines(engine, [L1_NEW], S)
            # a pooled connection may still hold other channels' notifications
            payloads = [
                n.payload
                for n in raw.notifies(timeout=2)
                if n.channel == registry.NOTIFY_CONNECTION
            ]
        finally:
            raw.execute("UNLISTEN *")
            raw.autocommit = (
                False  # back to the pool as it came: engine.begin() needs it
            )
    ev = registry.parse_line(L1_NEW)
    assert ev is not None
    assert payloads == [registry.connection_id(ev)]


@requires_db
def test_db_replayed_new_does_not_notify_again(engine: Engine) -> None:
    """rowcount is -1 for INSERT ... ON CONFLICT DO NOTHING with psycopg, so the insert
    must report itself via RETURNING; a replayed NEW line sends no second NOTIFY."""
    with engine.connect() as listener:
        raw = listener.connection.driver_connection
        raw.autocommit = True
        raw.execute(f"LISTEN {registry.NOTIFY_CONNECTION}")
        try:
            registry.process_lines(engine, [L1_NEW, L1_NEW], S)
            payloads = [
                n.payload
                for n in raw.notifies(timeout=2)
                if n.channel == registry.NOTIFY_CONNECTION
            ]
        finally:
            raw.execute("UNLISTEN *")
            raw.autocommit = (
                False  # back to the pool as it came: engine.begin() needs it
            )
    assert len(payloads) == 1


@requires_db
def test_db_replay_is_idempotent(engine: Engine) -> None:
    lines = [L1_NEW, L1_DESTROY, UDP_NEW]
    registry.process_lines(engine, lines, S)
    first = _rows(engine)
    registry.process_lines(engine, lines, S)
    assert _rows(engine) == first
    assert len(first) == 2


def test_loopback_is_detected_on_either_side() -> None:
    ev = registry.parse_line(LOOPBACK_NEW)
    assert ev is not None and registry.is_loopback(ev)
    l1 = registry.parse_line(L1_NEW)
    assert l1 is not None and not registry.is_loopback(l1)
    half = registry.parse_line(
        L1_NEW.replace("dst=192.168.20.10 sport=51542", "dst=127.0.0.53 sport=51542", 1)
    )
    assert half is not None and registry.is_loopback(half)


@requires_db
def test_db_loopback_is_not_stored(engine: Engine) -> None:
    lines = [LOOPBACK_NEW, L1_NEW, LOOPBACK_DESTROY]
    assert registry.process_lines(engine, lines, S) == 1
    [row] = _rows(engine)
    assert row["orig_src_ip"] == "192.168.10.10"


@requires_db
def test_db_destroy_without_new_is_skipped(engine: Engine) -> None:
    assert registry.process_lines(engine, [L1_DESTROY], S) == 0
    assert _rows(engine) == []


@requires_db
def test_db_port_reuse_closes_the_newest_open_row(engine: Engine) -> None:
    reuse_new = L1_NEW.replace("1794738606.012345", "1794738607.000000")
    reuse_destroy = L1_DESTROY.replace("1794738608.100001", "1794738609.000000")
    registry.process_lines(engine, [L1_NEW, reuse_new, reuse_destroy], S)
    old, new = _rows(engine)
    assert old["state"] == "new"
    assert new["state"] == "closed"
    assert new["last_seen_utc"] == "2026-11-15T10:30:09.000Z"
    # the next DESTROY closes the remaining open (older) row
    registry.process_lines(engine, [L1_DESTROY], S)
    assert [r["state"] for r in _rows(engine)] == ["closed", "closed"]


@requires_db
def test_db_bad_line_does_not_stop_the_loop(engine: Engine) -> None:
    n = registry.process_lines(engine, ["garbage", IPV6_NEW, L1_NEW, ICMP_NEW], S)
    assert n == 2
    assert {r["protocol"] for r in _rows(engine)} == {"TCP", "ICMP"}


@requires_db
def test_db_overflow_timestamp_between_good_lines(engine: Engine) -> None:
    n = registry.process_lines(engine, [L1_NEW, TS_OVERFLOW, L1_DESTROY], S)
    assert n == 2
    [row] = _rows(engine)
    assert row["state"] == "closed"


@requires_db
def test_cli_replays_a_conntrack_file(
    engine: Engine, tmp_path: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    f = tmp_path / "lines.txt"
    f.write_text(f"{L1_NEW}\n{L1_DESTROY}\n", encoding="utf-8")
    monkeypatch.setattr(db, "get_engine", lambda url=None: engine)
    monkeypatch.setattr("server.config.setup_logging", lambda level=None: None)
    registry.main(["--conntrack-file", str(f)])
    [row] = _rows(engine)
    assert row["state"] == "closed"


# ---------- coverage (health marker, Anas P1) ----------
def _cov(engine: Engine) -> list[dict[str, Any]]:
    t = db.registry_coverage
    with engine.connect() as c:
        return [
            dict(r) for r in c.execute(select(t).order_by(t.c.started_utc)).mappings()
        ]


def _feed(*lines: str | None) -> Any:
    import queue

    q: queue.Queue[Any] = queue.Queue()
    for line in lines:
        q.put(None if line is None else (line, registry._now()))
    return q


@requires_db
def test_db_follow_opens_one_session_and_moves_alive(engine: Engine) -> None:
    n = registry.follow(engine, _feed(L1_NEW, L1_DESTROY, None), S, heartbeat_s=0)
    assert n == 2
    [row] = _cov(engine)
    assert row["alive_utc"] >= row["started_utc"]
    assert len(_rows(engine)) == 1


@requires_db
def test_db_heartbeat_without_events(engine: Engine) -> None:
    import queue
    import threading

    q: queue.Queue[Any] = queue.Queue()
    threading.Timer(0.35, q.put, args=(None,)).start()
    registry.follow(engine, q, S, heartbeat_s=0.05)
    [row] = _cov(engine)
    assert (row["alive_utc"] - row["started_utc"]).total_seconds() >= 0.2


@requires_db
def test_db_conntrack_warning_starts_a_new_session(engine: Engine) -> None:
    warn = "conntrack v1.4.8 (conntrack-tools): WARNING: We have hit ENOBUFS!"
    registry.follow(engine, _feed(L1_NEW, warn, L1_DESTROY, None), S, heartbeat_s=0)
    assert len(_cov(engine)) == 2
    assert len(_rows(engine)) == 1


@requires_db
def test_db_failed_write_starts_a_new_session(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = registry.handle
    calls = {"n": 0}

    def flaky(*a: Any, **kw: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("db write failed")
        return real(*a, **kw)

    monkeypatch.setattr(registry, "handle", flaky)
    n = registry.follow(engine, _feed(L1_NEW, UDP_NEW, None), S, heartbeat_s=0)
    assert n == 1
    first, second = _cov(engine)
    assert second["started_utc"] >= first["alive_utc"]


@requires_db
def test_db_unparsed_event_lines_are_not_gaps(engine: Engine) -> None:
    registry.follow(engine, _feed(IPV6_NEW, L1_NEW, None), S, heartbeat_s=0)
    assert len(_cov(engine)) == 1


@requires_db
def test_db_backlog_never_claims_time_past_a_queued_warning(
    engine: Engine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Handling a backlog late must not move alive_utc past what was handled: the
    old row stops at or before the time the queued warning was read."""
    import queue
    from datetime import timedelta

    base = registry._now()
    clock = iter([base] + [base + timedelta(seconds=100)] * 50)
    monkeypatch.setattr(registry, "_now", lambda: next(clock))
    q: queue.Queue[Any] = queue.Queue()
    q.put((L1_NEW, base + timedelta(seconds=1)))
    q.put((UDP_NEW, base + timedelta(seconds=1.5)))
    warn_at = base + timedelta(seconds=2)
    q.put(
        ("conntrack v1.4.8 (conntrack-tools): WARNING: We have hit ENOBUFS!", warn_at)
    )
    q.put((L1_DESTROY, base + timedelta(seconds=3)))
    q.put(None)
    registry.follow(engine, q, S, heartbeat_s=0)
    first, second = _cov(engine)
    assert base + timedelta(seconds=1) <= first["alive_utc"] <= warn_at
    assert second["started_utc"] > warn_at


@requires_db
def test_db_unparsed_ipv4_event_is_a_gap(engine: Engine) -> None:
    broken = "[1794738618.000000]     [NEW] ipv4     2 tcp      6 120 SYN_SENT garbage"
    registry.follow(engine, _feed(L1_NEW, broken, None), S, heartbeat_s=0)
    assert len(_cov(engine)) == 2


@requires_db
def test_db_no_coverage_when_conntrack_events_are_off(engine: Engine) -> None:
    n = registry.follow(engine, _feed(L1_NEW, None), S, heartbeat_s=0, coverage=False)
    assert n == 1 and _cov(engine) == []


def test_conntrack_events_sysctl(tmp_path: Any) -> None:
    f = tmp_path / "nf_conntrack_events"
    f.write_text("0\n")
    assert registry.conntrack_events_enabled(str(f)) is False
    f.write_text("1\n")
    assert registry.conntrack_events_enabled(str(f)) is True
    assert registry.conntrack_events_enabled(str(tmp_path / "missing")) is None


@requires_db
def test_db_prune_deletes_only_old_sessions(engine: Engine) -> None:
    from datetime import timedelta

    now = registry._now()
    with engine.begin() as c:
        for sid, age in (("old", 31), ("recent", 29)):
            t = now - timedelta(days=age)
            c.execute(
                db.registry_coverage.insert().values(
                    session_id=sid, started_utc=t, alive_utc=t
                )
            )
    assert registry.coverage_prune(engine, now) == 1
    assert [r["session_id"] for r in _cov(engine)] == ["recent"]
