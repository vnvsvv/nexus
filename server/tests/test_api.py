"""Tests for server/api.py (R3a): incident upsert, heartbeat, incident view."""

from __future__ import annotations

import copy
import json
from typing import Any

import psycopg
import pytest
from conftest import load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, update

from nexus_contracts import ServerIncidentView, validate_against_schema
from server import db
from server.api import NOTIFY_INCIDENT, create_app, hash_token
from server.config import Settings

DASH = "dashtoken"
LIN_TOKEN = "linux-token"
WIN_TOKEN = "windows-token"
INC = "/api/v1/incidents"


def _client(engine) -> TestClient:
    return TestClient(
        create_app(engine, Settings(db_url="unused", dashboard_token=DASH))
    )


def _h(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _incident(version: int = 1) -> dict[str, Any]:
    doc = load_fixture("incident_linux_l1.json")
    doc["incident_version"] = version
    return doc


@pytest.fixture()
def client(engine) -> TestClient:
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert(),
            [
                {
                    "endpoint_id": "linux-vm-01",
                    "os": "linux",
                    "token_hash": hash_token(LIN_TOKEN),
                },
                {
                    "endpoint_id": "windows-vm-01",
                    "os": "windows",
                    "token_hash": hash_token(WIN_TOKEN),
                },
            ],
        )
    return _client(engine)


# ---------- no database needed ----------
def test_missing_token_is_401_with_error_shape() -> None:
    c = _client(create_engine("postgresql+psycopg://nobody@127.0.0.1:1/never_used"))
    r = c.post(INC, json=_incident())
    assert r.status_code == 401
    assert set(r.json()) == {"error"}


def test_invalid_json_is_400_with_error_shape() -> None:
    c = _client(create_engine("postgresql+psycopg://nobody@127.0.0.1:1/never_used"))
    r = c.post(
        INC,
        content=b"{not json",
        headers={**_h(DASH), "Content-Type": "application/json"},
    )
    assert r.status_code == 400
    assert r.json()["error"] and r.json()["details"]


# ---------- POST /incidents ----------
@requires_db
def test_upsert_stored_duplicate_stale(client, engine) -> None:
    r = client.post(INC, json=_incident(1), headers=_h(LIN_TOKEN))
    assert r.status_code == 200
    assert r.json() == {
        "status": "stored",
        "incident_id": _incident()["incident_id"],
        "incident_version": 1,
    }
    assert (
        client.post(INC, json=_incident(1), headers=_h(LIN_TOKEN)).json()["status"]
        == "duplicate"
    )

    v2 = _incident(2)
    v2["connections"][0]["dst_port"] = 9443
    assert client.post(INC, json=v2, headers=_h(LIN_TOKEN)).json()["status"] == "stored"
    assert client.post(INC, json=_incident(1), headers=_h(LIN_TOKEN)).json() == {
        "status": "stale",
        "incident_id": v2["incident_id"],
        "incident_version": 1,
    }
    with engine.connect() as conn:
        row = conn.execute(select(db.incidents)).one()
        conns = conn.execute(select(db.incident_connections)).all()
    assert row.incident_version == 2 and row.document == v2
    assert [(c.connection_id, c.dst_port, str(c.src_ip)) for c in conns] == [
        ("conn-000123", 9443, "192.168.10.10")
    ]


@requires_db
def test_upsert_sends_notify(client, engine) -> None:
    raw = engine.raw_connection()
    try:
        pg = raw.driver_connection
        pg.autocommit = True
        pg.execute(f"LISTEN {NOTIFY_INCIDENT}")
        assert (
            client.post(INC, json=_incident(1), headers=_h(LIN_TOKEN)).json()["status"]
            == "stored"
        )
        notes = list(pg.notifies(timeout=2, stop_after=1))
    finally:
        raw.close()
    assert len(notes) == 1
    assert json.loads(notes[0].payload) == {
        "endpoint_id": "linux-vm-01",
        "incident_id": _incident()["incident_id"],
        "incident_version": 1,
    }


@requires_db
def test_schema_violation_is_400(client) -> None:
    bad = _incident()
    del bad["rule_matches"]
    r = client.post(INC, json=bad, headers=_h(LIN_TOKEN))
    assert r.status_code == 400
    assert r.json()["error"] == "schema validation failed"
    assert any("rule_matches" in d for d in r.json()["details"])


@requires_db
def test_incident_id_must_carry_endpoint_prefix(client) -> None:
    bad = _incident()
    bad["incident_id"] = "windows-vm-01:INC-20261115T103007-0001"
    r = client.post(INC, json=bad, headers=_h(LIN_TOKEN))
    assert r.status_code == 400


@requires_db
@pytest.mark.parametrize("token", [WIN_TOKEN, DASH, "not-a-token"])
def test_wrong_token_is_401(client, token: str) -> None:
    r = client.post(INC, json=_incident(), headers=_h(token))
    assert r.status_code == 401
    assert "error" in r.json()


# ---------- POST /endpoints/{id}/heartbeat ----------
@requires_db
def test_heartbeat_updates_endpoint(client, engine) -> None:
    hb = load_fixture("heartbeat_example.json")
    r = client.post(
        "/api/v1/endpoints/linux-vm-01/heartbeat", json=hb, headers=_h(LIN_TOKEN)
    )
    assert r.status_code == 200
    body = r.json()
    assert {"server_time_utc", "ti_hashes_version"} <= set(body)
    assert body["server_time_utc"] == db.iso_utc(db.parse_utc(body["server_time_utc"]))
    with engine.connect() as conn:
        row = conn.execute(
            select(db.endpoints).where(db.endpoints.c.endpoint_id == "linux-vm-01")
        ).one()
    assert row.ip_addresses == hb["ip_addresses"]
    assert row.clock_offset_ms == hb["clock_offset_ms"]
    assert (
        row.sensor_status == "ok"
        and row.dry_run is True
        and row.agent_version == "0.1.0"
    )
    assert row.last_heartbeat_utc is not None


@requires_db
def test_heartbeat_rejects_other_endpoint(client) -> None:
    hb = load_fixture("heartbeat_example.json")
    assert (
        client.post(
            "/api/v1/endpoints/linux-vm-01/heartbeat", json=hb, headers=_h(WIN_TOKEN)
        ).status_code
        == 401
    )
    assert (
        client.post(
            "/api/v1/endpoints/windows-vm-01/heartbeat", json=hb, headers=_h(WIN_TOKEN)
        ).status_code
        == 400
    )
    bad = {k: v for k, v in hb.items() if k != "sensor_status"}
    assert (
        client.post(
            "/api/v1/endpoints/linux-vm-01/heartbeat", json=bad, headers=_h(LIN_TOKEN)
        ).status_code
        == 400
    )


# ---------- GET /incidents/{id} ----------
@requires_db
def test_get_incident_404_and_dashboard_only(client) -> None:
    iid = _incident()["incident_id"]
    assert client.get(f"{INC}/{iid}", headers=_h(DASH)).status_code == 404
    client.post(INC, json=_incident(), headers=_h(LIN_TOKEN))
    assert client.get(f"{INC}/{iid}", headers=_h(LIN_TOKEN)).status_code == 401


@requires_db
def test_view_before_correlation(client) -> None:
    doc = _incident()
    client.post(INC, json=doc, headers=_h(LIN_TOKEN))
    view = client.get(f"{INC}/{doc['incident_id']}", headers=_h(DASH)).json()
    assert validate_against_schema("server_incident_view", view) == []
    assert view["incident"] == doc
    assert (
        view["server"]["correlations"] == []
        and view["server"]["network_evidence"] == []
    )


def _seed_from_view_fixture(engine, fx: dict) -> None:
    s = fx["server"]
    inc = fx["incident"]
    with engine.begin() as conn:
        conn.execute(
            update(db.incidents)
            .where(db.incidents.c.incident_id == inc["incident_id"])
            .values(received_at_utc=db.parse_utc(s["received_at_utc"]))
        )
        for ev in s["network_evidence"]:
            gw = {k: v for k, v in ev["gateway_connection"].items() if k != "flow_ids"}
            for k in ("first_seen_utc", "last_seen_utc"):
                gw[k] = db.parse_utc(gw[k])
            conn.execute(db.gateway_connections.insert().values(**gw))
            for f in ev["flows"]:
                row = {k: v for k, v in f.items() if k != "ml"}
                for k in ("first_seen_utc", "last_seen_utc"):
                    row[k] = db.parse_utc(row[k])
                ml = f["ml"]
                row.update(
                    ml_label=ml["label"],
                    ml_score=ml["score"],
                    ml_threshold=ml["threshold"],
                    model_version=ml["model_version"],
                    ml_predicted_utc=db.parse_utc(ml["predicted_at_utc"]),
                )
                conn.execute(db.gateway_flows.insert().values(**row))
        for c in s["correlations"]:
            conn.execute(
                db.incident_correlations.insert().values(
                    endpoint_id=inc["endpoint_id"],
                    incident_id=inc["incident_id"],
                    incident_version=inc["incident_version"],
                    connection_id=c["connection_id"],
                    gateway_connection_id=c["gateway_connection_id"],
                    state=c["state"],
                    score=c["score"],
                    candidates=c["candidates"],
                    basis=c["basis"],
                    clock_offset_applied_ms=s["clock_offset_applied_ms"],
                    updated_utc=db.parse_utc(c["updated_utc"]),
                )
            )


@requires_db
def test_view_matches_fixture(client, engine) -> None:
    fx = load_fixture("server_incident_view_linux_l1.json")
    assert (
        client.post(INC, json=fx["incident"], headers=_h(LIN_TOKEN)).json()["status"]
        == "stored"
    )
    _seed_from_view_fixture(engine, fx)

    view = client.get(f"{INC}/{fx['incident']['incident_id']}", headers=_h(DASH)).json()
    assert validate_against_schema("server_incident_view", view) == []
    ServerIncidentView.model_validate(view)

    expected = copy.deepcopy(fx)
    expected["server"]["enrichment"] = []  # written by nexus-ti, not the API (test_ti.py)
    assert view == expected


@requires_db
def test_view_response_history_and_alerts(client, engine) -> None:
    doc = _incident()
    client.post(INC, json=doc, headers=_h(LIN_TOKEN))
    cmd = load_fixture("response_command_example.json")
    res = load_fixture("response_result_example.json")
    with engine.begin() as conn:
        conn.execute(
            db.response_commands.insert().values(
                **{**cmd, "created_utc": db.parse_utc(cmd["created_utc"])}
            )
        )
        conn.execute(
            db.response_results.insert().values(
                **{**res, "executed_utc": db.parse_utc(res["executed_utc"])}
            )
        )
        conn.execute(
            db.network_alerts.insert().values(
                alert_id="alert-0001", incident_id=doc["incident_id"]
            )
        )
    view = client.get(f"{INC}/{doc['incident_id']}", headers=_h(DASH)).json()
    assert validate_against_schema("server_incident_view", view) == []
    assert view["server"]["response_history"] == [{"command": cmd, "result": res}]
    assert view["server"]["network_alert_ids"] == ["alert-0001"]


# ---------- GET /incidents (IncidentSummary list) ----------
SUMMARY_REQUIRED = {
    "incident_id",
    "incident_version",
    "endpoint_id",
    "os",
    "status",
    "severity",
    "confidence",
    "title",
    "detected_at_utc",
    "technique_ids",
    "correlation_summary",
}


def test_list_incidents_needs_dashboard_token(client) -> None:
    assert client.get(INC).status_code == 401
    r = client.get(INC, headers=_h(LIN_TOKEN))
    assert r.status_code == 401 and r.json() == {"error": "dashboard token required"}


@pytest.mark.parametrize(
    "query", ["limit=0", "limit=501", "offset=-1", "status=new", "severity=urgent"]
)
def test_list_incidents_rejects_bad_query(client, query: str) -> None:
    r = client.get(f"{INC}?{query}", headers=_h(DASH))
    assert r.status_code == 400 and r.json()["error"] == "bad request"


@requires_db
def test_list_incidents_empty(client) -> None:
    assert client.get(INC, headers=_h(DASH)).json() == {"items": [], "total": 0}


@requires_db
def test_list_incidents_matches_view_fixture(client, engine) -> None:
    fx = load_fixture("server_incident_view_linux_l1.json")
    client.post(INC, json=fx["incident"], headers=_h(LIN_TOKEN))
    _seed_from_view_fixture(engine, fx)

    body = client.get(INC, headers=_h(DASH)).json()
    assert body["total"] == 1
    (item,) = body["items"]
    assert SUMMARY_REQUIRED <= set(item)
    inc = fx["incident"]
    for k in SUMMARY_REQUIRED - {"correlation_summary"}:
        assert item[k] == inc[k], k
    states = [c["state"] for c in fx["server"]["correlations"]]
    suspicious = sum(
        f["ml"]["label"] == "suspicious"
        for ev in fx["server"]["network_evidence"]
        for f in ev["flows"]
    )
    assert item["correlation_summary"] == {
        "matched": states.count("matched"),
        "ambiguous": states.count("ambiguous"),
        "pending": states.count("pending"),
        "unmatched": states.count("unmatched"),
        "ml_suspicious": suspicious,
    }
    assert item["local_response_status"] == inc["local_response"]["status"]


@requires_db
def test_list_incidents_ml_suspicious_counts_matched_flows(client, engine) -> None:
    fx = load_fixture("server_incident_view_linux_l1.json")
    client.post(INC, json=fx["incident"], headers=_h(LIN_TOKEN))
    _seed_from_view_fixture(engine, fx)
    with engine.begin() as conn:
        conn.execute(update(db.gateway_flows).values(ml_label="suspicious"))
    (item,) = client.get(INC, headers=_h(DASH)).json()["items"]
    flows = sum(len(ev["flows"]) for ev in fx["server"]["network_evidence"])
    assert flows > 0 and item["correlation_summary"]["ml_suspicious"] == flows


def _variant(endpoint_id: str, n: int, detected: str, **extra: Any) -> dict[str, Any]:
    doc = _incident()
    doc["endpoint_id"] = endpoint_id
    doc["incident_id"] = f"{endpoint_id}:INC-TEST-{n:04d}"
    doc["detected_at_utc"] = detected
    doc.update(extra)
    return doc


@requires_db
def test_list_incidents_order_filters_and_paging(client) -> None:
    docs = [
        _variant("linux-vm-01", 1, "2026-11-15T10:00:00.000Z", severity="low"),
        _variant("linux-vm-01", 2, "2026-11-15T12:00:00.000Z", status="closed"),
        _variant("linux-vm-01", 3, "2026-11-15T11:00:00.000Z"),
    ]
    for d in docs:
        assert client.post(INC, json=d, headers=_h(LIN_TOKEN)).status_code == 200

    def ids(query: str = "") -> tuple[list[str], int]:
        body = client.get(f"{INC}?{query}", headers=_h(DASH)).json()
        return [i["incident_id"] for i in body["items"]], body["total"]

    newest_first = [
        docs[1]["incident_id"],
        docs[2]["incident_id"],
        docs[0]["incident_id"],
    ]
    assert ids() == (newest_first, 3)
    assert ids("limit=1&offset=1") == ([newest_first[1]], 3)
    assert ids("status=closed") == ([docs[1]["incident_id"]], 1)
    assert ids("severity=low") == ([docs[0]["incident_id"]], 1)
    assert ids("endpoint_id=windows-vm-01") == ([], 0)


@requires_db
def test_list_incidents_shows_latest_version_and_title_fallback(client) -> None:
    doc = _incident()
    doc.pop("title", None)
    client.post(INC, json=doc, headers=_h(LIN_TOKEN))
    newer = copy.deepcopy(doc)
    newer["incident_version"] = 2
    client.post(INC, json=newer, headers=_h(LIN_TOKEN))
    (item,) = client.get(INC, headers=_h(DASH)).json()["items"]
    assert item["incident_version"] == 2
    assert item["title"] == doc["incident_id"]


def _count_statements(engine):
    """Context manager-free counter: returns (list, remove) for cursor executions."""
    seen: list[str] = []

    def _on_execute(conn, cursor, statement, *args) -> None:
        seen.append(statement)

    event.listen(engine, "before_cursor_execute", _on_execute)
    return seen, lambda: event.remove(engine, "before_cursor_execute", _on_execute)


@requires_db
@pytest.mark.parametrize("n", [1, 5])
def test_list_incidents_query_count_is_constant(client, engine, n: int) -> None:
    fx = load_fixture("server_incident_view_linux_l1.json")
    client.post(INC, json=fx["incident"], headers=_h(LIN_TOKEN))
    _seed_from_view_fixture(engine, fx)
    for i in range(1, n):
        doc = _variant("linux-vm-01", i, f"2026-11-15T09:00:0{i}.000Z")
        client.post(INC, json=doc, headers=_h(LIN_TOKEN))

    seen, remove = _count_statements(engine)
    try:
        body = client.get(f"{INC}?limit=500", headers=_h(DASH)).json()
    finally:
        remove()
    assert len(body["items"]) == n
    selects = [s for s in seen if s.lstrip().upper().startswith("SELECT")]
    # endpoint-token lookup is skipped for the dashboard token, so only the list
    # statements remain: count, page, correlation counts, suspicious flows.
    assert len(selects) == 4, selects


@requires_db
def test_list_incidents_total_matches_items_under_concurrent_insert(
    client, engine
) -> None:
    first = _variant("linux-vm-01", 1, "2026-11-15T10:00:00.000Z")
    late = _variant("linux-vm-01", 2, "2026-11-15T11:00:00.000Z")
    assert client.post(INC, json=first, headers=_h(LIN_TOKEN)).status_code == 200
    other = TestClient(
        create_app(engine, Settings(db_url="unused", dashboard_token=DASH))
    )
    fired = []

    def _after(conn, cursor, statement, *args) -> None:
        # Right after the list's count statement, another client stores an incident.
        if not fired and "count(" in statement.lower() and "incidents" in statement:
            fired.append(True)
            r = other.post(INC, json=late, headers=_h(LIN_TOKEN))
            assert r.status_code == 200 and r.json()["status"] == "stored"

    event.listen(engine, "after_cursor_execute", _after)
    try:
        body = client.get(INC, headers=_h(DASH)).json()
    finally:
        event.remove(engine, "after_cursor_execute", _after)
    assert fired
    assert body["total"] == len(body["items"]), body


@requires_db
def test_list_incidents_ml_suspicious_counts_each_flow_once(client, engine) -> None:
    fx = load_fixture("server_incident_view_linux_l1.json")
    inc = fx["incident"]
    client.post(INC, json=inc, headers=_h(LIN_TOKEN))
    _seed_from_view_fixture(engine, fx)
    c = fx["server"]["correlations"][0]
    with engine.begin() as conn:
        conn.execute(update(db.gateway_flows).values(ml_label="suspicious"))
        # A second matched connection of the same incident on the same gateway row.
        conn.execute(
            db.incident_correlations.insert().values(
                endpoint_id=inc["endpoint_id"],
                incident_id=inc["incident_id"],
                incident_version=inc["incident_version"],
                connection_id=c["connection_id"] + "-again",
                gateway_connection_id=c["gateway_connection_id"],
                state="matched",
            )
        )
    (item,) = client.get(INC, headers=_h(DASH)).json()["items"]
    flows = sum(len(ev["flows"]) for ev in fx["server"]["network_evidence"])
    assert item["correlation_summary"]["matched"] == 2
    assert item["correlation_summary"]["ml_suspicious"] == flows


# ---------- review fixes: validate before any write (PR #12 review F1, F2, F6-F8) ----------
def _state(engine) -> tuple:
    with engine.connect() as conn:
        inc = conn.execute(
            select(db.incidents.c.incident_version, db.incidents.c.document)
        ).all()
        conns = conn.execute(
            select(
                db.incident_connections.c.connection_id,
                db.incident_connections.c.dst_port,
            )
        ).all()
    return [tuple(r) for r in inc], [tuple(r) for r in conns]


def _listen(engine):
    """A fresh connection outside the pool, so no notification queued by another test leaks in."""
    url = engine.url.set(drivername="postgresql").render_as_string(hide_password=False)
    pg = psycopg.connect(url, autocommit=True)
    pg.execute(f"LISTEN {NOTIFY_INCIDENT}")
    return pg, pg


@requires_db
def test_malformed_revision_does_not_overwrite_valid_evidence(client, engine) -> None:
    """Omar's sequence: a bad v2 must be refused, so the corrected v2 is stored later."""
    v1 = _incident(1)
    assert client.post(INC, json=v1, headers=_h(LIN_TOKEN)).json()["status"] == "stored"
    before = _state(engine)

    bad = _incident(2)
    bad["evidence"][0]["event"]["timestamp_utc"] = "not-a-time"
    bad["connections"][0]["dst_port"] = 9443
    raw, pg = _listen(engine)
    try:
        r = client.post(INC, json=bad, headers=_h(LIN_TOKEN))
        notes = list(pg.notifies(timeout=0.5, stop_after=1))
    finally:
        raw.close()
    assert r.status_code == 400
    assert any("evidence/0/event/timestamp_utc" in d for d in r.json()["details"])
    assert notes == []
    assert _state(engine) == before

    assert (
        client.post(INC, json=v1, headers=_h(LIN_TOKEN)).json()["status"] == "duplicate"
    )
    good = _incident(2)
    good["connections"][0]["dst_port"] = 9443
    assert (
        client.post(INC, json=good, headers=_h(LIN_TOKEN)).json()["status"] == "stored"
    )
    view = client.get(f"{INC}/{good['incident_id']}", headers=_h(DASH)).json()
    assert view["incident"] == good


BAD_TIMESTAMPS = [
    "not-a-time",
    "2026-01-01T00:00:00",
    "2026-01-01",
    "2026-11-15T13:30:06.000+03:00",
    "2026-11-15T10:30:06.000z",
    "2026-13-45T10:30:06.000Z",
]


@requires_db
@pytest.mark.parametrize("value", BAD_TIMESTAMPS)
@pytest.mark.parametrize(
    "where",
    [
        "detected_at_utc",
        "connections/0/first_seen_utc",
        "evidence/0/event/timestamp_utc",
        "rule_matches/0/matched_at_utc",
    ],
)
def test_non_utc_timestamps_rejected_before_write(
    client, engine, where: str, value: str
) -> None:
    doc = _incident()
    node: Any = doc
    *parents, leaf = where.split("/")
    for p in parents:
        node = node[int(p)] if p.isdigit() else node[p]
    node[leaf] = value
    r = client.post(INC, json=doc, headers=_h(LIN_TOKEN))
    assert r.status_code == 400, r.text
    assert _state(engine) == ([], [])


def _mutate_ip(doc):
    doc["connections"][0]["src_ip"] = "not-an-ip"


def _mutate_empty_ip(doc):
    doc["connections"][0]["dst_ip"] = ""


def _mutate_scoped_ip(doc):
    doc["connections"][0]["dst_ip"] = "fe80::1%eth0"


def _mutate_dup_conn(doc):
    doc["connections"].append(copy.deepcopy(doc["connections"][0]))


def _mutate_version(doc):
    doc["incident_version"] = 2**31


def _mutate_nul(doc):
    doc["title"] = "bad\x00title"


def _mutate_long_id(doc):
    doc["connections"][0]["connection_id"] = "conn-" + "a" * 3000


def _mutate_foreign_event(doc):
    doc["evidence"][0]["event"]["endpoint_id"] = "windows-vm-01"


@requires_db
@pytest.mark.parametrize(
    "mutate",
    [
        _mutate_ip,
        _mutate_empty_ip,
        _mutate_scoped_ip,
        _mutate_dup_conn,
        _mutate_version,
        _mutate_nul,
        _mutate_long_id,
        _mutate_foreign_event,
    ],
)
def test_payloads_the_db_cannot_store_are_400(client, engine, mutate) -> None:
    doc = _incident()
    mutate(doc)
    raw, pg = _listen(engine)
    try:
        r = client.post(INC, json=doc, headers=_h(LIN_TOKEN))
        notes = list(pg.notifies(timeout=0.3, stop_after=1))
    finally:
        raw.close()
    assert r.status_code == 400, r.text
    assert set(r.json()) == {"error", "details"}
    assert "bad\x00title" not in r.text and "a" * 300 not in r.text
    assert notes == [] and _state(engine) == ([], [])


@requires_db
def test_heartbeat_rejects_non_utc_time(client) -> None:
    hb = load_fixture("heartbeat_example.json")
    hb["sent_at_utc"] = "2026-11-15T10:30:00"
    r = client.post(
        "/api/v1/endpoints/linux-vm-01/heartbeat", json=hb, headers=_h(LIN_TOKEN)
    )
    assert r.status_code == 400


def test_internal_errors_do_not_echo_details() -> None:
    c = TestClient(
        create_app(
            create_engine("postgresql+psycopg://nobody@127.0.0.1:1/never_used"),
            Settings(db_url="unused", dashboard_token=DASH),
        ),
        raise_server_exceptions=False,
    )
    r = c.post(
        INC, json=_incident(), headers=_h("endpoint-token")
    )  # auth hits the dead DB
    assert r.status_code == 500
    assert r.json() == {"error": "internal error"}


# ---------- review N1: payloads Python's json accepts but PostgreSQL cannot store ----------
def _post_raw(client, url: str, doc: dict, token: str):
    # json.dumps writes NaN/Infinity tokens and "\ud800" escapes, exactly as a bad peer could.
    return client.post(
        url,
        content=json.dumps(doc),
        headers={**_h(token), "Content-Type": "application/json"},
    )


def _n1_surrogate_title(doc):
    doc["title"] = "x\ud800"


def _n1_surrogate_attribute(doc):
    doc["evidence"][0]["event"]["attributes"] = {"note": "\ud800"}


def _n1_surrogate_key(doc):
    doc["evidence"][0]["event"]["attributes"] = {"k\ud800": "v"}


def _n1_nan_attribute(doc):
    doc["evidence"][0]["event"]["attributes"] = {"ratio": float("nan")}


def _n1_infinity_attribute(doc):
    doc["evidence"][0]["event"]["attributes"] = {"ratio": float("inf")}


@requires_db
@pytest.mark.parametrize(
    "mutate",
    [
        _n1_surrogate_title,
        _n1_surrogate_attribute,
        _n1_surrogate_key,
        _n1_nan_attribute,
        _n1_infinity_attribute,
    ],
)
def test_unstorable_text_and_numbers_are_400(client, engine, mutate) -> None:
    doc = _incident()
    mutate(doc)
    pg = _listen(engine)[0]
    try:
        r = _post_raw(client, INC, doc, LIN_TOKEN)
        notes = list(pg.notifies(timeout=0.3, stop_after=1))
    finally:
        pg.close()
    assert r.status_code == 400, r.text
    assert notes == [] and _state(engine) == ([], [])


def test_1e999_parses_as_infinity() -> None:
    # Guards the assumption behind the Infinity case above.
    assert json.loads('{"x": 1e999}')["x"] == float("inf")


@requires_db
@pytest.mark.parametrize(
    "field,value",
    [
        ("clock_offset_ms", float("nan")),
        ("clock_offset_ms", float("inf")),
        ("agent_version", "0.1\ud800"),
    ],
    ids=["nan", "infinity", "surrogate"],
)
def test_heartbeat_unstorable_values_are_400(
    client, engine, field: str, value: Any
) -> None:
    hb = load_fixture("heartbeat_example.json")
    hb[field] = value
    r = _post_raw(client, "/api/v1/endpoints/linux-vm-01/heartbeat", hb, LIN_TOKEN)
    assert r.status_code == 400, r.text
    with engine.connect() as conn:
        row = conn.execute(
            select(db.endpoints).where(db.endpoints.c.endpoint_id == "linux-vm-01")
        ).one()
    assert row.last_heartbeat_utc is None and row.clock_offset_ms is None


# ---------- review N4: process ids stay in the endpoint's namespace ----------
def _set(doc: dict, path: str, value: Any) -> None:
    node: Any = doc
    *parents, leaf = path.split("/")
    for p in parents:
        node = node[int(p)] if p.isdigit() else node[p]
    node[leaf] = value


@requires_db
@pytest.mark.parametrize(
    "path",
    [
        "root_process_instance_id",
        "process_nodes/0/process_instance_id",
        "process_nodes/1/parent_process_instance_id",
        "evidence/0/event/process_instance_id",
        "connections/0/process_instance_id",
    ],
)
def test_foreign_process_ids_are_400(client, engine, path: str) -> None:
    doc = _incident()
    _set(doc, path, "windows-vm-01:proc-1")
    r = client.post(INC, json=doc, headers=_h(LIN_TOKEN))
    assert r.status_code == 400, r.text
    assert any(d.startswith(path) for d in r.json()["details"])
    assert _state(engine) == ([], [])


@requires_db
def test_free_form_process_references_are_not_checked(client) -> None:
    doc = _incident()
    doc["evidence"][0]["event"]["attributes"] = {
        "process_instance_id": "windows-vm-01:x"
    }
    assert (
        client.post(INC, json=doc, headers=_h(LIN_TOKEN)).json()["status"] == "stored"
    )


# ---------- review N2: a 500 never logs document content ----------
def test_get_engine_hides_parameters() -> None:
    assert db.get_engine(
        "postgresql+psycopg://nobody@127.0.0.1:1/never_used"
    ).hide_parameters


@requires_db
def test_500_log_has_no_document_content(client, monkeypatch, caplog) -> None:
    import psycopg.errors
    from sqlalchemy.exc import OperationalError

    import server.api as api_mod

    sentinel = "N2-SENTINEL-7f3a"
    orig = psycopg.errors.LockNotAvailable(
        f'CONTEXT: JSON data, line 1: "title": "{sentinel}"'
    )

    def boom(*_a: Any, **_k: Any) -> str:
        raise OperationalError("INSERT ...", {"document": {"title": sentinel}}, orig)

    monkeypatch.setattr(api_mod, "_store_incident", boom)
    doc = _incident()
    doc["title"] = sentinel
    caplog.set_level("ERROR", logger="nexus.api")
    c = TestClient(client.app, raise_server_exceptions=False)
    r = c.post(INC, json=doc, headers=_h(LIN_TOKEN))
    assert r.status_code == 500 and r.json() == {"error": "internal error"}
    records = [rec for rec in caplog.records if rec.name == "nexus.api"]
    assert records and records[-1].fields["error_class"] == "OperationalError"
    assert records[-1].fields["cause_class"] == "LockNotAvailable"
    from server.config import _JsonFormatter

    text = "\n".join(_JsonFormatter().format(rec) for rec in records)
    assert sentinel not in text and sentinel not in caplog.text
