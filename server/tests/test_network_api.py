"""R6 V5c: GET /network/alerts, GET /network/flows/{flow_id} and GET /stream (SSE).

The list and flow routes run through TestClient. The stream is an endless response, so it
runs on a real uvicorn server in a thread and is read with httpx, line by line.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import uvicorn
from conftest import load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from nexus_contracts import validate_against_schema
from server import api, auth, db
from server import flows as flows_mod
from server import ti as ti_mod
from server.api import create_app, hash_token
from server.config import Settings
from server.flows import NOTIFY_ALERT

pytestmark = requires_db

DASH = "dashtoken"
LIN = "linux-token"
FLOW = load_fixture("flow_record_example.json")
GW = load_fixture("gateway_connection_example.json")
T0 = db.parse_utc("2026-11-15T10:30:10.000Z")


def _h(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture()
def app(engine):
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert().values(
                endpoint_id="linux-vm-01", os="linux", token_hash=hash_token(LIN)
            )
        )
        gw = {k: v for k, v in GW.items() if k != "flow_ids"}
        for k in ("first_seen_utc", "last_seen_utc"):
            gw[k] = db.parse_utc(gw[k])
        conn.execute(db.gateway_connections.insert().values(**gw))
    return create_app(engine, Settings(db_url="unused", dashboard_token=DASH))


@pytest.fixture()
def client(app) -> TestClient:
    return TestClient(app)


def add_flow(engine, flow_id: str, **changes: Any) -> dict[str, Any]:
    """Store the fixture FlowRecord under another flow_id; returns the record."""
    record = {**FLOW, "flow_id": flow_id, **changes}
    row = {k: v for k, v in record.items() if k != "ml"}
    for k in ("first_seen_utc", "last_seen_utc"):
        row[k] = db.parse_utc(row[k])
    ml = record.get("ml")
    if ml:
        row |= {
            "ml_label": ml["label"],
            "ml_score": ml["score"],
            "ml_threshold": ml["threshold"],
            "model_version": ml["model_version"],
            "ml_predicted_utc": db.parse_utc(ml["predicted_at_utc"]),
        }
    with engine.begin() as conn:
        conn.execute(db.gateway_flows.insert().values(**row))
    return record


def add_alert(
    engine, alert_id: str, flow_id: str | None, minutes: int, incident_id=None
) -> None:
    with engine.begin() as conn:
        if incident_id is not None:
            conn.execute(
                db.incidents.insert().values(
                    endpoint_id="linux-vm-01",
                    incident_id=incident_id,
                    incident_version=1,
                    document={},
                )
            )
        conn.execute(
            db.network_alerts.insert().values(
                alert_id=alert_id,
                flow_id=flow_id,
                gateway_connection_id=GW["gateway_connection_id"],
                ml_label="suspicious",
                ml_score=0.91,
                created_utc=T0 + timedelta(minutes=minutes),
                incident_id=incident_id,
            )
        )


# ---------- GET /network/flows/{flow_id} ----------
def test_flow_detail_round_trips_the_fixture(client, engine) -> None:
    expected = add_flow(engine, FLOW["flow_id"])
    r = client.get(f"/api/v1/network/flows/{FLOW['flow_id']}", headers=_h(DASH))
    assert r.status_code == 200, r.text
    assert validate_against_schema("flow_record", r.json()) == []
    assert r.json() == expected


def test_flow_detail_keeps_duplicate_of(client, engine) -> None:
    add_flow(engine, "gw:flow-primary")
    add_flow(engine, "gw:flow-copy", capture_interface="ens-win")
    with engine.begin() as conn:
        conn.execute(
            db.gateway_flows.update()
            .where(db.gateway_flows.c.flow_id == "gw:flow-copy")
            .values(duplicate_of="gw:flow-primary")
        )
    body = client.get("/api/v1/network/flows/gw:flow-copy", headers=_h(DASH)).json()
    assert body["duplicate_of"] == "gw:flow-primary"
    assert validate_against_schema("flow_record", body) == []


def test_flow_detail_404_and_reader_only(client) -> None:
    url = "/api/v1/network/flows/gw:flow-missing"
    assert client.get(url, headers=_h(DASH)).status_code == 404
    assert client.get(url, headers=_h(LIN)).status_code == 401
    assert client.get(url).status_code == 401


# ---------- GET /network/alerts ----------
def test_alerts_newest_first_with_their_flow(client, engine) -> None:
    flow = add_flow(engine, "gw:flow-a")
    add_flow(engine, "gw:flow-b")
    add_alert(engine, "gw:alert-old", "gw:flow-a", 0)
    add_alert(engine, "gw:alert-new", "gw:flow-b", 5, incident_id="linux-vm-01:INC-1")
    r = client.get("/api/v1/network/alerts", headers=_h(DASH))
    assert r.status_code == 200, r.text
    items = r.json()
    assert [a["alert_id"] for a in items] == ["gw:alert-new", "gw:alert-old"]
    old = items[1]
    assert old == {
        "alert_id": "gw:alert-old",
        "gateway_connection_id": GW["gateway_connection_id"],
        "created_utc": "2026-11-15T10:30:10.000Z",
        "incident_id": None,
        "flow": flow,
    }
    for a in items:
        assert validate_against_schema("flow_record", a["flow"]) == []


def test_alerts_linked_filter_and_limit(client, engine) -> None:
    add_flow(engine, "gw:flow-a")
    add_alert(engine, "gw:alert-1", "gw:flow-a", 1)
    add_alert(engine, "gw:alert-2", "gw:flow-a", 2, incident_id="linux-vm-01:INC-2")
    add_alert(engine, "gw:alert-3", "gw:flow-a", 3)

    def ids(query: str) -> list[str]:
        r = client.get(f"/api/v1/network/alerts{query}", headers=_h(DASH))
        assert r.status_code == 200, r.text
        return [a["alert_id"] for a in r.json()]

    assert ids("?linked=true") == ["gw:alert-2"]
    assert ids("?linked=false") == ["gw:alert-3", "gw:alert-1"]
    assert ids("?limit=1") == ["gw:alert-3"]


def test_alert_without_a_flow_is_listed_without_one(client, engine) -> None:
    add_alert(engine, "gw:alert-x", None, 0)
    [item] = client.get("/api/v1/network/alerts", headers=_h(DASH)).json()
    assert "flow" not in item


@pytest.mark.parametrize("query", ["?limit=0", "?limit=501", "?linked=maybe"])
def test_alerts_reject_bad_query(client, query: str) -> None:
    r = client.get(f"/api/v1/network/alerts{query}", headers=_h(DASH))
    assert r.status_code == 400


def test_alerts_reader_only(client) -> None:
    assert client.get("/api/v1/network/alerts", headers=_h(LIN)).status_code == 401


# ---------- GET /stream ----------
@contextmanager
def live(app) -> Iterator[str]:
    server = uvicorn.Server(
        uvicorn.Config(
            app,
            host="127.0.0.1",
            port=0,
            log_level="warning",
            timeout_graceful_shutdown=1,
        )
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 10
    while not server.started:
        assert time.monotonic() < deadline, "uvicorn did not start"
        time.sleep(0.02)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)


@contextmanager
def open_stream(
    base: str, token: str = DASH, cookie: str | None = None
) -> Iterator[Iterator[str]]:
    """Lines of the stream, after the server confirmed its LISTEN (': connected')."""
    # The session cookie is __Host- (Secure); httpx keeps those for https only, so the
    # plain-http test server gets it as a header.
    headers = {"Cookie": f"{auth.COOKIE_NAME}={cookie}"} if cookie else _h(token)
    with (
        httpx.Client(base_url=base, trust_env=False, timeout=10) as http,
        http.stream("GET", "/api/v1/stream", headers=headers) as r,
    ):
        assert r.status_code == 200
        assert r.headers["content-type"].startswith("text/event-stream")
        lines = r.iter_lines()
        assert next(lines) == ": connected"
        yield lines


def next_event(lines: Iterator[str]) -> dict[str, Any]:
    event = None
    for line in lines:
        if line.startswith("event: "):
            event = line.removeprefix("event: ")
        elif line.startswith("data: "):
            data = json.loads(line.removeprefix("data: "))
            assert data["type"] == event
            return data
    raise AssertionError("stream ended")


def test_stream_sends_network_alert_created(app, engine) -> None:
    add_flow(engine, "gw:flow-a")
    with live(app) as base, open_stream(base) as lines:
        with engine.begin() as conn:
            add_alert(engine, "gw:alert-a", "gw:flow-a", 0)
            conn.execute(select(func.pg_notify(NOTIFY_ALERT, "gw:alert-a")))
        assert next_event(lines) == {
            "type": "network_alert.created",
            "id": "gw:alert-a",
            "payload_summary": {
                "gateway_connection_id": GW["gateway_connection_id"],
                "ml_score": 0.91,
            },
        }


def test_stream_sends_incident_created_then_updated(app, engine) -> None:
    doc = load_fixture("incident_linux_l1.json")
    with live(app) as base, open_stream(base) as lines:
        with httpx.Client(base_url=base, trust_env=False, timeout=10) as http:
            for version in (1, 2):
                r = http.post(
                    "/api/v1/incidents",
                    json={**doc, "incident_version": version},
                    headers=_h(LIN),
                )
                assert r.status_code in (200, 201), r.text
        events = [next_event(lines), next_event(lines)]
    assert [(e["type"], e["payload_summary"]["incident_version"]) for e in events] == [
        ("incident.created", 1),
        ("incident.updated", 2),
    ]
    assert {e["id"] for e in events} == {doc["incident_id"]}


def test_stream_skips_a_notify_whose_row_is_gone(app, engine) -> None:
    add_flow(engine, "gw:flow-a")
    with live(app) as base, open_stream(base) as lines:
        with engine.begin() as conn:
            conn.execute(select(func.pg_notify(NOTIFY_ALERT, "gw:alert-missing")))
            add_alert(engine, "gw:alert-b", "gw:flow-a", 0)
            conn.execute(select(func.pg_notify(NOTIFY_ALERT, "gw:alert-b")))
        assert next_event(lines)["id"] == "gw:alert-b"


def test_stream_keep_alive_and_release_on_disconnect(app, monkeypatch) -> None:
    monkeypatch.setattr(api, "SSE_KEEPALIVE_SECONDS", 0.2)
    with live(app) as base:
        with open_stream(base) as lines:
            assert next(lines) == ""
            assert next(lines) == ": keep-alive"
            assert app.state.open_streams == 1
        deadline = time.monotonic() + 5
        while app.state.open_streams:
            assert time.monotonic() < deadline, "stream not released"
            time.sleep(0.05)


def test_stream_cap_returns_503(app, monkeypatch) -> None:
    monkeypatch.setattr(api, "SSE_MAX_STREAMS", 1)
    with live(app) as base, open_stream(base):
        with httpx.Client(base_url=base, trust_env=False, timeout=10) as http:
            r = http.get("/api/v1/stream", headers=_h(DASH))
        assert r.status_code == 503
        assert r.json() == {"error": "too many open streams"}


def test_stream_needs_a_reader(app) -> None:
    # On the live server: a stream opened by mistake would hang TestClient, not fail.
    with (
        live(app) as base,
        httpx.Client(base_url=base, trust_env=False, timeout=5) as http,
    ):
        assert http.get("/api/v1/stream").status_code == 401
        assert http.get("/api/v1/stream", headers=_h(LIN)).status_code == 401


def test_stream_channel_names_match_their_publishers() -> None:
    assert api.NOTIFY_ALERT == flows_mod.NOTIFY_ALERT
    assert api.NOTIFY_EVENT == ti_mod.NOTIFY_EVENT


def test_stream_forwards_enrichment_events_from_nexus_ti(app, engine) -> None:
    """Review B1 on #37: nexus-ti announces new enrichment on nexus_event."""
    with live(app) as base, open_stream(base) as lines:
        with engine.begin() as conn:
            ti_mod._notify(conn, "linux-vm-01:INC-1", {"enrichment": 2})
        assert next_event(lines) == {
            "type": "incident.updated",
            "id": "linux-vm-01:INC-1",
            "payload_summary": {"enrichment": 2},
        }


def test_stream_forwards_response_updated(app, engine) -> None:
    """R8d: command state changes (queued -> delivered -> completed/expired) reach the
    dashboard. Same payload shape as server.response.notify_updated."""
    payload = {
        "type": "response.updated",
        "id": "cmd-0001",
        "payload_summary": {"status": "completed", "result": "dry_run"},
    }
    with live(app) as base, open_stream(base) as lines:
        with engine.begin() as conn:
            conn.execute(select(func.pg_notify(api.NOTIFY_EVENT, json.dumps(payload))))
        assert next_event(lines) == payload


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        "[]",
        json.dumps({"type": "evil\nevent: x", "id": "a", "payload_summary": {}}),
        json.dumps({"type": "network_alert.created", "id": "a", "payload_summary": {}}),
        json.dumps({"type": "incident.updated", "id": 1, "payload_summary": {}}),
        json.dumps({"type": "incident.updated", "id": "a", "payload_summary": []}),
    ],
)
def test_stream_drops_unexpected_nexus_event_payloads(app, engine, payload) -> None:
    with live(app) as base, open_stream(base) as lines:
        with engine.begin() as conn:
            conn.execute(select(func.pg_notify(api.NOTIFY_EVENT, payload)))
            ti_mod._notify(conn, "linux-vm-01:INC-2", {"enrichment": 1})
        assert next_event(lines)["id"] == "linux-vm-01:INC-2"


def _session(engine, monkeypatch) -> str:
    monkeypatch.setattr(auth, "SCRYPT_N", 2**10)
    auth._dummy_hash.cache_clear()
    now = datetime.now(UTC)
    with engine.begin() as conn:
        conn.execute(
            db.analysts.insert().values(
                username="alice",
                password_hash=auth.hash_password("pw-for-tests-only"),
                role="viewer",
                created_utc=now,
                password_changed_utc=now,
            )
        )
    result = auth.login(engine, "alice", "pw-for-tests-only", now, timedelta(hours=8))
    assert result is not None
    return result[0]


def test_stream_ends_when_its_session_is_revoked(app, engine, monkeypatch) -> None:
    """Pre-integration note on #37: an open stream must not outlive its session."""
    monkeypatch.setattr(api, "SSE_KEEPALIVE_SECONDS", 0.2)
    cookie = _session(engine, monkeypatch)
    with live(app) as base, open_stream(base, cookie=cookie) as lines:
        assert next(lines) == ""
        assert next(lines) == ": keep-alive"
        with engine.begin() as conn:
            auth.revoke_session(conn, cookie, datetime.now(UTC))
        deadline = time.monotonic() + 5
        rest = []
        for line in lines:  # keep-alives every 0.2 s keep this loop moving
            rest.append(line)
            assert time.monotonic() < deadline, "stream still open after revoke"
        # the for loop ended: the server closed the response
    assert ": session ended" in rest
    deadline = time.monotonic() + 5
    while app.state.open_streams:
        assert time.monotonic() < deadline, "stream not released"
        time.sleep(0.05)


def test_stream_does_not_keep_its_session_alive(app, engine, monkeypatch) -> None:
    monkeypatch.setattr(api, "SSE_KEEPALIVE_SECONDS", 0.2)
    cookie = _session(engine, monkeypatch)
    s = db.analyst_sessions
    old = datetime.now(UTC) - timedelta(minutes=5)  # past TOUCH_EVERY, inside idle
    with live(app) as base, open_stream(base, cookie=cookie) as lines:
        # Opening the stream is an ordinary request and may refresh last_seen; the
        # re-checks that follow must not.
        with engine.begin() as conn:
            conn.execute(s.update().values(last_seen_utc=old))
        for _ in range(3):
            while next(lines) != ": keep-alive":
                pass
    with engine.connect() as conn:
        assert conn.execute(select(s.c.last_seen_utc)).scalar_one() == old


def test_event_with_non_string_type_is_dropped() -> None:
    """Anas, review of #42: a list or object type is dropped, not a TypeError that
    ends the stream. The row lookup is never reached, so no engine is needed."""
    for bad in (["incident.updated"], {"a": 1}, 7):
        payload = json.dumps({"type": bad, "id": "x", "payload_summary": {}})
        assert api._event(None, api.NOTIFY_EVENT, payload) is None


def test_stream_carries_the_correlator_match(app, engine) -> None:
    """V5d end to end: a correlator sweep reaches /stream as incident.updated."""
    from server import correlator

    doc = load_fixture("incident_linux_l1.json")
    with live(app) as base, open_stream(base) as lines:
        with httpx.Client(base_url=base, trust_env=False, timeout=10) as http:
            r = http.post("/api/v1/incidents", json=doc, headers=_h(LIN))
            assert r.status_code in (200, 201), r.text
        assert next_event(lines)["type"] == "incident.created"
        now = correlator.parse_utc("2026-11-15T10:30:07.000Z")
        assert correlator.sweep(
            engine, now=now, endpoint_ips={"linux-vm-01": ("192.168.10.10",)}
        ) == {"matched": 1}
        event = next_event(lines)
    assert event["type"] == "incident.updated" and event["id"] == doc["incident_id"]
    assert event["payload_summary"]["correlation"] == "matched"
    assert (
        event["payload_summary"]["gateway_connection_id"] == GW["gateway_connection_id"]
    )
