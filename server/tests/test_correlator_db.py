"""Correlator worker against real PostgreSQL (R5): sweep, idempotency, NOTIFY wake-up.

Skipped unless NEXUS_TEST_DB_URL points at a database whose name contains "test".
Acceptance (Gate G1): the L1 incident posted through the API is matched to the
gateway fixture row with score >= 1.5, and the assembled view validates.
"""

from __future__ import annotations

import threading
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from conftest import TEST_DB_URL, listening, load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from nexus_contracts import validate_against_schema
from server import correlator as c
from server import db
from server.api import NOTIFY_INCIDENT, create_app, hash_token
from server.config import Settings, parse_endpoint_ips

pytestmark = requires_db

DASH = "dashtoken"
LIN = "linux-token"
INC = "/api/v1/incidents"
IPS = {"linux-vm-01": ("192.168.10.10",)}
GW = load_fixture("gateway_connection_example.json")
HOST_T = c.parse_utc("2026-11-15T10:30:06.000Z")  # first_seen of conn-000123


def at(seconds: float):
    return HOST_T + timedelta(seconds=seconds)


@pytest.fixture()
def client(engine) -> TestClient:
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert(),
            [
                {
                    "endpoint_id": "linux-vm-01",
                    "os": "linux",
                    "token_hash": hash_token(LIN),
                }
            ],
        )
    return TestClient(
        create_app(engine, Settings(db_url="unused", dashboard_token=DASH))
    )


def post_l1(client: TestClient, version: int = 1) -> None:
    doc = load_fixture("incident_linux_l1.json")
    doc["incident_version"] = version
    r = client.post(INC, json=doc, headers={"Authorization": f"Bearer {LIN}"})
    assert r.status_code in (200, 201), r.text


def insert_gw(engine, **changes: Any) -> None:
    row = {k: v for k, v in GW.items() if k != "flow_ids"} | changes
    for k in ("first_seen_utc", "last_seen_utc"):
        if row.get(k):
            row[k] = c.parse_utc(row[k])
    with engine.begin() as conn:
        conn.execute(db.gateway_connections.insert(), [row])


def corr_rows(engine) -> list[Any]:
    t = db.incident_correlations
    with engine.connect() as conn:
        return conn.execute(select(t).order_by(t.c.id)).all()


def run_sweep(engine, now, ips=IPS) -> dict[str, int]:
    return c.sweep(engine, now=now, endpoint_ips=ips)


# ---------- Gate G1 ----------
def test_l1_posted_then_swept_is_matched_and_view_validates(client, engine) -> None:
    insert_gw(engine)
    post_l1(client)
    assert run_sweep(engine, at(1.9)) == {"matched": 1}
    [row] = corr_rows(engine)
    assert (row.state, row.gateway_connection_id, row.basis) == (
        "matched",
        "gw:conn-00500",
        "observed",
    )
    assert row.score >= c.STRONG_SCORE and row.score == pytest.approx(2.498, abs=1e-3)
    assert row.incident_version == 1

    r = client.get(
        f"{INC}/linux-vm-01:INC-20261115T103007-0001",
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 200, r.text
    view = r.json()
    validate_against_schema("server_incident_view", view)
    assert view["server"]["correlations"][0]["state"] == "matched"
    assert (
        view["server"]["network_evidence"][0]["gateway_connection"][
            "gateway_connection_id"
        ]
        == "gw:conn-00500"
    )


def test_endpoint_ips_come_from_heartbeat_column_too(client, engine) -> None:
    with engine.begin() as conn:
        conn.execute(update(db.endpoints).values(ip_addresses=["192.168.10.10"]))
    insert_gw(engine)
    post_l1(client)
    assert run_sweep(engine, at(1.9), ips={}) == {"matched": 1}


# ---------- pending retry ----------
def test_late_registry_row_pending_then_matched(client, engine) -> None:
    post_l1(client)
    assert run_sweep(engine, at(1)) == {"pending": 1}
    assert [r.state for r in corr_rows(engine)] == ["pending"]
    insert_gw(engine)
    assert run_sweep(engine, at(61)) == {"matched": 1}
    rows = corr_rows(engine)
    assert len(rows) == 1 and rows[0].state == "matched"


def test_pending_becomes_unmatched_after_window(client, engine) -> None:
    post_l1(client)
    run_sweep(engine, at(1))
    run_sweep(engine, at(c.PENDING_RETRY_SECONDS + 1))
    [row] = corr_rows(engine)
    assert (row.state, row.gateway_connection_id) == ("unmatched", None)
    assert row.note == c.NOTE_COVERAGE_UNKNOWN  # no registry_coverage row
    assert (
        run_sweep(engine, at(c.PENDING_RETRY_SECONDS + 120)) == {}
    )  # final: no more work


# ---------- idempotency ----------
def test_repeated_sweeps_write_one_row(client, engine) -> None:
    post_l1(client)
    for s in (1, 2, 3):
        run_sweep(engine, at(s))
    insert_gw(engine)
    for s in (4, 5):
        run_sweep(engine, at(s))
    assert len(corr_rows(engine)) == 1


def test_unique_key_rejects_a_second_row(client, engine) -> None:
    insert_gw(engine)
    post_l1(client)
    run_sweep(engine, at(1))
    t = db.incident_correlations
    with pytest.raises(Exception, match="uq_inccorr_item"), engine.begin() as conn:
        conn.execute(
            t.insert().values(
                endpoint_id="linux-vm-01",
                incident_id="linux-vm-01:INC-20261115T103007-0001",
                incident_version=1,
                connection_id="conn-000123",
                state="pending",
            )
        )


def test_final_row_is_never_overwritten(client, engine) -> None:
    """An analyst pin (or any final state) survives later sweeps."""
    post_l1(client)
    run_sweep(engine, at(c.PENDING_RETRY_SECONDS + 1))  # unmatched
    t = db.incident_correlations
    with engine.begin() as conn:
        conn.execute(
            update(t).values(
                state="matched",
                gateway_connection_id=None,
                basis="inferred",
                note="pinned",
            )
        )
    insert_gw(engine)
    run_sweep(engine, at(2))
    [row] = corr_rows(engine)
    assert (row.basis, row.note) == ("inferred", "pinned")


def test_new_incident_version_gets_its_own_row(client, engine) -> None:
    insert_gw(engine)
    post_l1(client, 1)
    run_sweep(engine, at(1))
    post_l1(client, 2)
    run_sweep(engine, at(2))
    assert [(r.incident_version, r.state) for r in corr_rows(engine)] == [
        (1, "matched"),
        (2, "matched"),
    ]


# ---------- ambiguous ----------
def test_port_reuse_is_ambiguous(client, engine) -> None:
    insert_gw(engine)
    insert_gw(
        engine,
        gateway_connection_id="gw:conn-00501",
        first_seen_utc="2026-11-15T10:30:08.000Z",
    )
    post_l1(client)
    assert run_sweep(engine, at(3)) == {"ambiguous": 1}
    [row] = corr_rows(engine)
    assert row.gateway_connection_id is None
    assert [x["gateway_connection_id"] for x in row.candidates] == [
        "gw:conn-00500",
        "gw:conn-00501",
    ]


# ---------- robustness ----------
def test_one_bad_item_does_not_stop_the_sweep(client, engine, monkeypatch) -> None:
    insert_gw(engine)
    post_l1(client)
    real = c.process_item
    calls = {"n": 0}

    def flaky(*a, **k):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return real(*a, **k)

    monkeypatch.setattr(c, "process_item", flaky)
    assert run_sweep(engine, at(1)) == {"error": 1}
    assert run_sweep(engine, at(1)) == {"matched": 1}  # retried on the next sweep


def test_candidate_query_uses_both_directions(engine) -> None:
    insert_gw(engine)
    doc = load_fixture("incident_linux_l1.json")
    hc = c.HostConnection.model_validate(doc["connections"][0])
    rev = hc.model_copy(
        update={
            "src_ip": hc.dst_ip,
            "src_port": hc.dst_port,
            "dst_ip": hc.src_ip,
            "dst_port": hc.src_port,
        }
    )
    with engine.connect() as conn:
        assert [
            r.gateway_connection_id for r in c.find_candidates(conn, hc, HOST_T, 5.0)
        ] == ["gw:conn-00500"]
        assert [
            r.gateway_connection_id for r in c.find_candidates(conn, rev, HOST_T, 5.0)
        ] == ["gw:conn-00500"]
        assert c.find_candidates(conn, hc, HOST_T + timedelta(seconds=6), 5.0) == []


# ---------- NOTIFY wake-up ----------
def test_notify_from_api_wakes_the_worker(client, engine) -> None:
    # NOTIFY channels are per database, not per schema, so a plain connection hears it.
    listener = psycopg.connect(c._psycopg_dsn(TEST_DB_URL), autocommit=True)
    try:
        listener.execute(f"LISTEN {c.NOTIFY_INCIDENT}")
        assert c.NOTIFY_INCIDENT == NOTIFY_INCIDENT
        threading.Timer(0.3, post_l1, args=(client,)).start()
        assert c.wait_for_notify(listener, timeout_s=10) >= 1
    finally:
        listener.close()


def test_run_one_loop_matches(client, engine) -> None:
    insert_gw(engine)
    post_l1(client)
    settings = Settings(
        db_url=TEST_DB_URL,
        dashboard_token=None,
        endpoint_ips=IPS,
        pending_retry_s=10**9,
    )
    c.run(engine, settings, max_loops=1)  # real clock: row is old, but W is huge here
    assert [r.state for r in corr_rows(engine)] == ["matched"]


def test_parse_endpoint_ips() -> None:
    assert parse_endpoint_ips("a:1.1.1.1, a:2.2.2.2,b:3.3.3.3") == {
        "a": ("1.1.1.1", "2.2.2.2"),
        "b": ("3.3.3.3",),
    }
    assert parse_endpoint_ips("") == {}
    with pytest.raises(RuntimeError):
        parse_endpoint_ips("nocolon")


def test_unmatched_weak_candidates_stored_and_returned_by_api(client, engine) -> None:
    insert_gw(engine)
    post_l1(client)
    run_sweep(
        engine, at(c.PENDING_RETRY_SECONDS + 1), ips={}
    )  # IP unknown -> weak only
    [row] = corr_rows(engine)
    assert (row.state, row.note) == ("unmatched", c.NOTE_NO_QUALIFYING)
    assert row.candidates == [
        {"gateway_connection_id": "gw:conn-00500", "score": 0.998}
    ]
    r = client.get(
        f"{INC}/linux-vm-01:INC-20261115T103007-0001",
        headers={"Authorization": f"Bearer {DASH}"},
    )
    view = r.json()
    validate_against_schema("server_incident_view", view)
    corr = view["server"]["correlations"][0]
    assert (corr["state"], corr["note"]) == ("unmatched", c.NOTE_NO_QUALIFYING)
    assert view["server"]["network_evidence"] == []


# ---------- V5b: network alerts linked by the correlator's decision ----------
def add_alert(engine, incident_id: str | None = None) -> None:
    with engine.begin() as conn:
        conn.execute(
            db.gateway_flows.insert().values(
                flow_id="gw:flow-a", gateway_connection_id="gw:conn-00500"
            )
        )
        conn.execute(
            db.network_alerts.insert().values(
                alert_id="gw:alert-a",
                flow_id="gw:flow-a",
                gateway_connection_id="gw:conn-00500",
                ml_label="suspicious",
                incident_id=incident_id,
            )
        )


def alert_incident(engine) -> str | None:
    with engine.connect() as conn:
        return conn.execute(select(db.network_alerts.c.incident_id)).scalar_one()


def test_alert_raised_before_the_match_gets_the_incident(client, engine) -> None:
    insert_gw(engine)
    add_alert(engine)
    post_l1(client)
    assert run_sweep(engine, at(1)) == {"matched": 1}
    assert alert_incident(engine) == "linux-vm-01:INC-20261115T103007-0001"


def test_pending_correlation_does_not_link_the_alert(client, engine) -> None:
    insert_gw(engine, orig_dst_port=9999)  # not this incident's tuple
    add_alert(engine)
    post_l1(client)
    run_sweep(engine, at(1))
    assert alert_incident(engine) is None


def test_alert_already_linked_keeps_its_incident(client, engine) -> None:
    insert_gw(engine)
    with engine.begin() as conn:
        conn.execute(
            db.incidents.insert().values(
                endpoint_id="linux-vm-01",
                incident_id="linux-vm-01:INC-OTHER",
                incident_version=1,
                document={},
            )
        )
    add_alert(engine, incident_id="linux-vm-01:INC-OTHER")
    post_l1(client)
    assert run_sweep(engine, at(1)) == {"matched": 1}
    assert alert_incident(engine) == "linux-vm-01:INC-OTHER"


# ---------- V5d: live incident.updated on nexus_event ----------
INC_ID = "linux-vm-01:INC-20261115T103007-0001"


def test_first_pending_sends_one_event_and_a_repeat_sweep_none(client, engine) -> None:
    post_l1(client)
    with listening(engine, db.NOTIFY_EVENT) as first:
        assert run_sweep(engine, at(1)) == {"pending": 1}
    with listening(engine, db.NOTIFY_EVENT) as repeat:
        run_sweep(engine, at(2))
    [event] = first
    assert event["type"] == "incident.updated" and event["id"] == INC_ID
    assert event["payload_summary"] == {
        "connection_id": load_fixture("incident_linux_l1.json")["connections"][0][
            "connection_id"
        ],
        "correlation": "pending",
    }
    assert repeat == []


def test_match_event_counts_the_alerts_it_linked(client, engine) -> None:
    insert_gw(engine)
    add_alert(engine)
    post_l1(client)
    with listening(engine, db.NOTIFY_EVENT) as events:
        assert run_sweep(engine, at(1)) == {"matched": 1}
    [event] = events
    summary = event["payload_summary"]
    assert (summary["correlation"], summary["gateway_connection_id"]) == (
        "matched",
        "gw:conn-00500",
    )
    assert summary["alerts_linked"] == 1


def test_pending_then_unmatched_sends_two_events(client, engine) -> None:
    post_l1(client)
    with listening(engine, db.NOTIFY_EVENT) as events:
        run_sweep(engine, at(1))
        run_sweep(engine, at(c.PENDING_RETRY_SECONDS + 1))
        run_sweep(engine, at(c.PENDING_RETRY_SECONDS + 120))
    assert [e["payload_summary"]["correlation"] for e in events] == [
        "pending",
        "unmatched",
    ]
    assert "alerts_linked" not in events[1]["payload_summary"]


def test_rolled_back_write_sends_no_event(engine) -> None:
    with (
        listening(engine, db.NOTIFY_EVENT) as events,
        pytest.raises(RuntimeError),
        engine.begin() as conn,
    ):
        db.publish_event(conn, "incident.updated", "x", {"a": 1})
        raise RuntimeError("roll back")
    assert events == []


# ---------- start-up checks + database outage (G1 follow-ups, Anas P2-P4) ----------
def _settings(**kw: Any) -> Settings:
    base: dict[str, Any] = {"db_url": TEST_DB_URL, "dashboard_token": None}
    base.update(kw)
    return Settings(**base)


def test_startup_check_passes_with_key_and_env_ips(engine, caplog) -> None:
    caplog.set_level("WARNING", logger="nexus.correlator")
    c.startup_checks(engine, _settings(endpoint_ips=IPS))
    assert "no endpoint IPs" not in caplog.text


def test_startup_check_refuses_without_unique_key(engine) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "ALTER TABLE incident_correlations DROP CONSTRAINT uq_inccorr_item"
        )
    with pytest.raises(c.StartupCheckError, match="uq_inccorr_item"):
        c.startup_checks(engine, _settings(endpoint_ips=IPS))


def test_startup_check_warns_without_any_endpoint_ip(engine, caplog) -> None:
    caplog.set_level("WARNING", logger="nexus.correlator")
    c.startup_checks(engine, _settings())
    assert "no endpoint IPs" in caplog.text


def test_startup_check_accepts_ips_from_endpoints_table(engine, caplog) -> None:
    caplog.set_level("WARNING", logger="nexus.correlator")
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert().values(
                endpoint_id="linux-vm-01", os="linux", ip_addresses=["192.168.10.10"]
            )
        )
    c.startup_checks(engine, _settings())
    assert "no endpoint IPs" not in caplog.text


def test_run_survives_a_database_outage(client, engine, monkeypatch, caplog) -> None:
    insert_gw(engine)
    post_l1(client)
    real_connect = psycopg.connect
    calls = {"n": 0}

    def flaky_connect(*a: Any, **kw: Any) -> psycopg.Connection:
        calls["n"] += 1
        if calls["n"] == 1:
            raise psycopg.OperationalError("server closed the connection")
        return real_connect(*a, **kw)

    slept: list[float] = []
    monkeypatch.setattr(c.psycopg, "connect", flaky_connect)
    monkeypatch.setattr(c, "_sleep", slept.append)
    caplog.set_level("WARNING", logger="nexus.correlator")
    c.run(engine, _settings(endpoint_ips=IPS, pending_retry_s=10**9), max_loops=2)
    assert "database unavailable" in caplog.text
    assert slept == [1.0]
    assert [r.state for r in corr_rows(engine)] == ["matched"]


def test_run_reconnects_when_a_sweep_loses_the_database(engine, monkeypatch) -> None:
    from sqlalchemy.exc import OperationalError

    outcomes: list[Any] = [OperationalError("SELECT", {}, Exception("gone")), {}, {}]

    def fake_sweep(*a: Any, **kw: Any) -> dict[str, int]:
        nxt = outcomes.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    slept: list[float] = []
    monkeypatch.setattr(c, "sweep", fake_sweep)
    monkeypatch.setattr(c, "wait_for_notify", lambda *a, **kw: 0)
    monkeypatch.setattr(c, "_sleep", slept.append)
    c.run(engine, _settings(endpoint_ips=IPS), max_loops=3)
    assert outcomes == [] and slept == [1.0]


def test_backoff_doubles_and_caps(engine, monkeypatch) -> None:
    def down(*a: Any, **kw: Any) -> None:
        raise psycopg.OperationalError("down")

    slept: list[float] = []
    monkeypatch.setattr(c.psycopg, "connect", down)
    monkeypatch.setattr(c, "_sleep", slept.append)
    c.run(engine, _settings(), max_loops=8)
    assert slept == [1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0]


def test_main_exits_when_startup_check_fails(engine, monkeypatch) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql(
            "ALTER TABLE incident_correlations DROP CONSTRAINT uq_inccorr_item"
        )
    monkeypatch.setattr(
        "server.config.load_settings", lambda: _settings(endpoint_ips=IPS)
    )
    monkeypatch.setattr(c.db, "get_engine", lambda url: engine)
    ran: list[bool] = []
    monkeypatch.setattr(c, "run", lambda *a, **kw: ran.append(True))
    with pytest.raises(SystemExit) as ei:
        c.main()
    assert ei.value.code == 1 and ran == []


# ---------- registry coverage (health marker, Anas P1) ----------
def insert_cov(engine, start: float, alive: float, sid: str = "regcov-test") -> None:
    with engine.begin() as conn:
        conn.execute(
            db.registry_coverage.insert().values(
                session_id=sid, started_utc=at(start), alive_utc=at(alive)
            )
        )


def _final_unmatched(client, engine) -> Any:
    post_l1(client)
    run_sweep(engine, at(1))
    run_sweep(engine, at(c.PENDING_RETRY_SECONDS + 1))
    [row] = corr_rows(engine)
    assert row.state == "unmatched"
    return row


def set_offset(engine, offset_ms: float | None) -> None:
    with engine.begin() as conn:
        conn.execute(
            update(db.endpoints)
            .where(db.endpoints.c.endpoint_id == "linux-vm-01")
            .values(clock_offset_ms=offset_ms)
        )


def test_covered_window_says_no_gateway_record(client, engine) -> None:
    insert_cov(engine, -3600, 3600)
    set_offset(engine, 0.0)  # clock offset known (heartbeat)
    assert _final_unmatched(client, engine).note == c.NOTE_NO_RECORD


def test_unknown_clock_offset_is_unknown(client, engine) -> None:
    insert_cov(engine, -3600, 3600)  # e.g. a manual submit with no heartbeat
    assert _final_unmatched(client, engine).note == c.NOTE_COVERAGE_UNKNOWN


def test_tuple_open_before_the_window_is_unknown(client, engine) -> None:
    """conntrack sent NEW long before t; the row is still open, so no candidate within
    T, but the gateway did record this tuple: never claim NO_GATEWAY_RECORD."""
    insert_cov(engine, -3600, 3600)
    set_offset(engine, 0.0)
    insert_gw(
        engine,
        first_seen_utc="2026-11-15T10:00:00.000Z",
        last_seen_utc=None,
        state="new",
    )
    assert _final_unmatched(client, engine).note == c.NOTE_COVERAGE_UNKNOWN


def test_tuple_closed_before_the_window_still_counts_as_no_record(
    client, engine
) -> None:
    insert_cov(engine, -3600, 3600)
    set_offset(engine, 0.0)
    insert_gw(
        engine,
        first_seen_utc="2026-11-15T10:00:00.000Z",
        last_seen_utc="2026-11-15T10:05:00.000Z",
        state="closed",
    )
    assert _final_unmatched(client, engine).note == c.NOTE_NO_RECORD


def test_startup_check_refuses_without_coverage_table(engine) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql("DROP TABLE registry_coverage")
    with pytest.raises(c.StartupCheckError, match="init-db"):
        c.startup_checks(engine, _settings(endpoint_ips=IPS))


def test_session_ending_inside_window_is_unknown(client, engine) -> None:
    insert_cov(engine, -3600, 2)  # registry died 2 s after t, before t + W (5 s)
    assert _final_unmatched(client, engine).note == c.NOTE_COVERAGE_UNKNOWN


def test_session_starting_inside_window_is_unknown(client, engine) -> None:
    insert_cov(engine, -2, 3600)  # registry started 2 s before t: t - W not covered
    assert _final_unmatched(client, engine).note == c.NOTE_COVERAGE_UNKNOWN


def test_two_sessions_with_a_gap_are_unknown(client, engine) -> None:
    insert_cov(engine, -3600, -1, "regcov-a")
    insert_cov(engine, 1, 3600, "regcov-b")  # 2 s gap around t
    assert _final_unmatched(client, engine).note == c.NOTE_COVERAGE_UNKNOWN


def test_coverage_never_changes_a_match(client, engine) -> None:
    insert_cov(engine, -3600, 3600)
    insert_gw(engine)
    post_l1(client)
    assert run_sweep(engine, at(1)) == {"matched": 1}


def _hc(**kw: Any) -> Any:
    doc = load_fixture("incident_linux_l1.json")["connections"][0] | kw
    return c.HostConnection.model_validate(doc)


def test_registry_covers_edges(engine) -> None:
    insert_cov(engine, -5, 5)
    with engine.connect() as conn:
        assert c.registry_covers(conn, _hc(), HOST_T, 5.0, 0.0) is True
        assert c.registry_covers(conn, _hc(), HOST_T, 5.001, 0.0) is None
        assert c.registry_covers(conn, _hc(), HOST_T, 5.0, None) is None
        v6 = _hc(src_ip="fd00::10", dst_ip="fd00::20")
        assert c.registry_covers(conn, v6, HOST_T, 5.0, 0.0) is None


def test_backoff_resets_after_a_good_session(engine, monkeypatch) -> None:
    from sqlalchemy.exc import OperationalError

    def gone() -> Exception:
        return OperationalError("SELECT", {}, Exception("gone"))

    outcomes: list[Any] = [gone(), {}, gone(), {}, {}]

    def fake_sweep(*a: Any, **kw: Any) -> dict[str, int]:
        nxt = outcomes.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        return nxt

    slept: list[float] = []
    monkeypatch.setattr(c, "sweep", fake_sweep)
    monkeypatch.setattr(c, "wait_for_notify", lambda *a, **kw: 0)
    monkeypatch.setattr(c, "_sleep", slept.append)
    c.run(engine, _settings(endpoint_ips=IPS), max_loops=4)
    assert outcomes == [] and slept == [1.0, 1.0]  # second outage starts at 1 s again


def test_startup_waits_for_the_database(engine, monkeypatch) -> None:
    real = c.startup_checks
    calls = {"n": 0}

    def flaky(*a: Any, **kw: Any) -> None:
        calls["n"] += 1
        if calls["n"] <= 2:
            raise psycopg.OperationalError("not up yet")
        real(*a, **kw)

    slept: list[float] = []
    monkeypatch.setattr(c, "startup_checks", flaky)
    monkeypatch.setattr(c, "_sleep", slept.append)
    c.checked_startup(engine, _settings(endpoint_ips=IPS))
    assert calls["n"] == 3 and slept == [1.0, 2.0]


def test_startup_gives_up_only_when_told(engine, monkeypatch) -> None:
    def down(*a: Any, **kw: Any) -> None:
        raise psycopg.OperationalError("down")

    monkeypatch.setattr(c, "startup_checks", down)
    monkeypatch.setattr(c, "_sleep", lambda _s: None)
    with pytest.raises(psycopg.OperationalError):
        c.checked_startup(engine, _settings(), max_attempts=3)
