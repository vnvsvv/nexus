"""POST /incidents/{incident_id}/correlations/{connection_id}/pin (02-CORRELATION 5.3).

The ambiguous correlation is made by the real correlator sweep: the L1 incident fixture
plus two gateway rows with the same tuple (port reuse), as in test_correlator_db.py.
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import timedelta
from typing import Any

import psycopg
import pytest
from conftest import TEST_DB_URL, listening, load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from nexus_contracts import validate_against_schema
from server import auth, db
from server import correlator as c
from server.api import NOTIFY_EVENT, create_app, hash_token
from server.config import Settings

pytestmark = requires_db

ORIGIN = "https://nexus-server:8443"
DASH = "dashtoken"
LIN = "linux-token"
PW = "correct horse battery"
GW = load_fixture("gateway_connection_example.json")
INCIDENT = load_fixture("incident_linux_l1.json")
INC_ID = INCIDENT["incident_id"]
CONN_ID = INCIDENT["connections"][0]["connection_id"]
PIN = f"/api/v1/incidents/{INC_ID}/correlations/{CONN_ID}/pin"
IPS = {"linux-vm-01": ("192.168.10.10",)}
HOST_T = c.parse_utc("2026-11-15T10:30:06.000Z")  # first_seen of conn-000123
A, B = "gw:conn-00500", "gw:conn-00501"


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "SCRYPT_N", 2**10)
    auth._dummy_hash.cache_clear()


def _client(engine) -> TestClient:
    settings = Settings(
        db_url="unused", dashboard_token=DASH, allowed_origins=(ORIGIN,)
    )
    return TestClient(create_app(engine, settings), base_url="https://testserver")


def _add(engine, username: str, role: str) -> int:
    now = c.parse_utc("2026-12-16T00:00:00.000Z")
    with engine.begin() as conn:
        return conn.execute(
            db.analysts.insert()
            .values(
                username=username,
                password_hash=auth.hash_password(PW),
                role=role,
                created_utc=now,
                password_changed_utc=now,
            )
            .returning(db.analysts.c.analyst_id)
        ).scalar_one()


def _login(client: TestClient, username: str) -> dict[str, str]:
    r = client.post(
        "/auth/login",
        json={"username": username, "password": PW},
        headers={"Origin": ORIGIN},
    )
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": r.json()["csrf_token"], "Origin": ORIGIN}


def _insert_gw(engine, **changes: Any) -> None:
    row = {k: v for k, v in GW.items() if k != "flow_ids"} | changes
    for k in ("first_seen_utc", "last_seen_utc"):
        if row.get(k):
            row[k] = c.parse_utc(row[k])
    with engine.begin() as conn:
        conn.execute(db.gateway_connections.insert(), [row])


def _row(engine) -> Any:
    t = db.incident_correlations
    with engine.connect() as conn:
        [row] = conn.execute(select(t)).all()
    return row


@pytest.fixture()
def ambiguous(engine) -> Any:
    """L1 stored through the API, then one correlator sweep: one ambiguous row (A, B)."""
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert().values(
                endpoint_id="linux-vm-01", os="linux", token_hash=hash_token(LIN)
            )
        )
    _insert_gw(engine)
    _insert_gw(
        engine, gateway_connection_id=B, first_seen_utc="2026-11-15T10:30:08.000Z"
    )
    r = _client(engine).post(
        "/api/v1/incidents", json=INCIDENT, headers={"Authorization": f"Bearer {LIN}"}
    )
    assert r.status_code in (200, 201), r.text
    counts = c.sweep(engine, now=HOST_T + timedelta(seconds=3), endpoint_ips=IPS)
    assert counts == {"ambiguous": 1}
    return engine


def _alert(engine, alert_id: str, gw_id: str, incident_id: str | None = None) -> None:
    with engine.begin() as conn:
        conn.execute(
            db.network_alerts.insert().values(
                alert_id=alert_id,
                gateway_connection_id=gw_id,
                ml_label="suspicious",
                ml_score=0.9,
                created_utc=HOST_T,
                incident_id=incident_id,
            )
        )


def _alerts(engine) -> dict[str, str | None]:
    t = db.network_alerts
    with engine.connect() as conn:
        return {r.alert_id: r.incident_id for r in conn.execute(select(t)).all()}


def test_responder_pins_a_stored_candidate(ambiguous) -> None:
    engine = ambiguous
    _add(engine, "bob", "responder")
    _alert(engine, "alert-a", A)
    _alert(engine, "alert-b", B)
    _alert(engine, "alert-old", A, incident_id="linux-vm-01:INC-older")
    before = _row(engine)
    client = _client(engine)
    headers = _login(client, "bob")

    with psycopg.connect(
        TEST_DB_URL.replace("+psycopg", ""), autocommit=True
    ) as listener:
        listener.execute(f"LISTEN {NOTIFY_EVENT}")
        r = client.post(
            PIN, json={"gateway_connection_id": B, "note": "pcap"}, headers=headers
        )
        assert r.status_code == 200, r.text
        events = [
            json.loads(n.payload) for n in listener.notifies(timeout=2, stop_after=1)
        ]

    out = r.json()
    assert out["state"] == "matched" and out["basis"] == "inferred"
    assert out["gateway_connection_id"] == B
    assert out["note"] == "analyst pinned by user:bob: pcap"
    assert out["score"] == before.candidates[1]["score"]
    assert out["candidates"] == before.candidates  # the alternatives stay on record

    row = _row(engine)
    assert (row.state, row.gateway_connection_id, row.basis) == (
        "matched",
        B,
        "inferred",
    )
    assert row.note == out["note"] and row.updated_utc > before.updated_utc
    # Only B's unlinked alert gets the incident; A's and an already linked one do not.
    assert _alerts(engine) == {
        "alert-a": None,
        "alert-b": INC_ID,
        "alert-old": "linux-vm-01:INC-older",
    }
    assert events == [
        {
            "type": "incident.updated",
            "id": INC_ID,
            "payload_summary": {
                "pinned": CONN_ID,
                "gateway_connection_id": B,
                "alerts_linked": 1,
            },
        }
    ]

    view = client.get(f"/api/v1/incidents/{INC_ID}", headers=headers).json()
    assert validate_against_schema("server_incident_view", view) == []
    [corr] = view["server"]["correlations"]
    assert corr["state"] == "matched" and corr["gateway_connection_id"] == B
    assert [
        e["gateway_connection"]["gateway_connection_id"]
        for e in view["server"]["network_evidence"]
    ] == [B]

    # A later sweep leaves the pin alone: the correlator only rewrites pending rows.
    c.sweep(engine, now=HOST_T + timedelta(seconds=60), endpoint_ips=IPS)
    assert _row(engine).gateway_connection_id == B


def test_second_pin_is_409(ambiguous) -> None:
    engine = ambiguous
    _add(engine, "bob", "responder")
    client = _client(engine)
    headers = _login(client, "bob")
    r = client.post(
        PIN, json={"gateway_connection_id": A, "note": "  tcpdump  "}, headers=headers
    )
    assert r.status_code == 200
    assert r.json()["note"] == "analyst pinned by user:bob: tcpdump"
    r = client.post(
        PIN, json={"gateway_connection_id": B, "note": "x"}, headers=headers
    )
    assert r.status_code == 409
    assert r.json() == {
        "error": "correlation is not ambiguous",
        "details": ["state is matched"],
    }
    assert _row(engine).gateway_connection_id == A


@pytest.mark.parametrize("state", ["matched", "pending", "unmatched"])
def test_only_ambiguous_rows_can_be_pinned(ambiguous, state: str) -> None:
    engine = ambiguous
    with engine.begin() as conn:
        conn.execute(update(db.incident_correlations).values(state=state))
    r = _client(engine).post(
        PIN,
        json={"gateway_connection_id": A, "note": "x"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 409 and r.json()["details"] == [f"state is {state}"]
    assert _row(engine).state == state


def test_not_a_candidate_is_422(ambiguous) -> None:
    engine = ambiguous
    _insert_gw(
        engine, gateway_connection_id="gw:conn-00999"
    )  # real row, not a candidate
    r = _client(engine).post(
        PIN,
        json={"gateway_connection_id": "gw:conn-00999", "note": "x"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 422
    assert r.json()["error"] == "not a stored candidate of this correlation"
    assert _row(engine).state == "ambiguous"


def test_unknown_incident_or_connection_is_404(ambiguous) -> None:
    client = _client(ambiguous)
    h = {"Authorization": f"Bearer {DASH}"}
    body = {"gateway_connection_id": A, "note": "x"}
    r = client.post(
        f"/api/v1/incidents/nope/correlations/{CONN_ID}/pin", json=body, headers=h
    )
    assert r.status_code == 404 and r.json()["error"] == "incident not found"
    r = client.post(
        f"/api/v1/incidents/{INC_ID}/correlations/conn-x/pin", json=body, headers=h
    )
    assert r.status_code == 404 and r.json()["error"] == "correlation not found"


def test_only_the_current_incident_version(ambiguous) -> None:
    """A newer version has no correlation row yet, so the old version's row is not pinned."""
    engine = ambiguous
    doc = {**INCIDENT, "incident_version": 2}
    r = _client(engine).post(
        "/api/v1/incidents", json=doc, headers={"Authorization": f"Bearer {LIN}"}
    )
    assert r.status_code in (200, 201), r.text
    r = _client(engine).post(
        PIN,
        json={"gateway_connection_id": A, "note": "x"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 404
    assert _row(engine).state == "ambiguous"


def test_viewer_csrf_and_endpoint_token_refused(ambiguous) -> None:
    engine = ambiguous
    _add(engine, "alice", "viewer")
    _add(engine, "bob", "responder")
    body = {"gateway_connection_id": A, "note": "x"}
    client = _client(engine)
    r = client.post(PIN, json=body, headers=_login(client, "alice"))
    assert r.status_code == 403 and r.json() == {"error": "forbidden"}
    client = _client(engine)
    _login(client, "bob")
    r = client.post(PIN, json=body, headers={"Origin": ORIGIN})  # no CSRF token
    assert r.status_code == 403 and r.json() == {"error": "csrf check failed"}
    r = client.post(PIN, json=body, headers={"X-CSRF-Token": "wrong", "Origin": ORIGIN})
    assert r.status_code == 403
    r = _client(engine).post(PIN, json=body, headers={"Authorization": f"Bearer {LIN}"})
    assert r.status_code == 401
    r = _client(engine).post(PIN, json=body)
    assert r.status_code == 401
    assert _row(engine).state == "ambiguous"


def test_dashboard_token_pin_is_named(ambiguous) -> None:
    r = _client(ambiguous).post(
        PIN,
        json={"gateway_connection_id": A, "note": "x"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 200
    assert r.json()["note"] == "analyst pinned by user:dashboard-token: x"


@pytest.mark.parametrize(
    "body",
    [
        [],
        {"note": "x"},
        {"gateway_connection_id": A},
        {"gateway_connection_id": 5, "note": "x"},
        {"gateway_connection_id": A, "note": None},
        {"gateway_connection_id": A, "note": "x", "score": 9},
        {"gateway_connection_id": "", "note": "x"},
        {"gateway_connection_id": A, "note": "x" * 1001},
        {"gateway_connection_id": A, "note": "bad\x00note"},
        {"gateway_connection_id": A, "note": ""},
        {"gateway_connection_id": A, "note": " \t\n "},
    ],
)
def test_bad_body_is_400(ambiguous, body: Any) -> None:
    r = _client(ambiguous).post(
        PIN, json=body, headers={"Authorization": f"Bearer {DASH}"}
    )
    assert r.status_code == 400, r.text
    assert _row(ambiguous).state == "ambiguous"


def test_nul_in_path_is_400(ambiguous) -> None:
    r = _client(ambiguous).post(
        f"/api/v1/incidents/{INC_ID}/correlations/conn%00x/pin",
        json={"gateway_connection_id": A, "note": "x"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 400


def test_unknown_fields_are_capped_at_20(ambiguous) -> None:
    body = {"gateway_connection_id": A, "note": "x"} | {
        f"f{i:02d}": 1 for i in range(30)
    }
    r = _client(ambiguous).post(
        PIN, json=body, headers={"Authorization": f"Bearer {DASH}"}
    )
    assert r.status_code == 400 and len(r.json()["details"]) == 20


def test_audit_log_names_the_analyst_not_the_note(ambiguous, caplog) -> None:
    engine = ambiguous
    bob = _add(engine, "bob", "responder")
    client = _client(engine)
    with caplog.at_level(logging.INFO, logger="nexus.api"):
        r = client.post(
            PIN,
            json={"gateway_connection_id": A, "note": "secret-reason"},
            headers=_login(client, "bob"),
        )
    assert r.status_code == 200
    [rec] = [x for x in caplog.records if x.getMessage() == "correlation pinned"]
    assert rec.fields["analyst_id"] == bob
    assert rec.fields["requested_by"] == "user:bob"
    assert rec.fields["gateway_connection_id"] == A
    assert "secret-reason" not in json.dumps(rec.fields)


def test_two_pins_at_the_same_time_one_wins(ambiguous) -> None:
    """Both requests reach the row lock; the loser sees matched and gets 409."""
    engine = ambiguous
    barrier = threading.Barrier(2)
    results: dict[str, int] = {}

    def pin(gw_id: str) -> None:
        client = _client(engine)
        barrier.wait()
        r = client.post(
            PIN,
            json={"gateway_connection_id": gw_id, "note": "race"},
            headers={"Authorization": f"Bearer {DASH}"},
        )
        results[gw_id] = r.status_code

    threads = [threading.Thread(target=pin, args=(g,)) for g in (A, B)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert sorted(results.values()) == [200, 409]
    [winner] = [g for g, code in results.items() if code == 200]
    assert _row(engine).gateway_connection_id == winner


def test_new_version_waits_for_the_pin(ambiguous, monkeypatch) -> None:
    """A real pin, paused inside its transaction (after its FOR SHARE read of the
    incident), makes POST /incidents of version 2 wait; once the pin commits, v2 is
    stored and the pin stands on v1."""
    engine = ambiguous
    real_lock = db.lock_connection
    inside, release = threading.Event(), threading.Event()

    def paused_lock(conn: Any, gw_id: str) -> None:
        inside.set()
        assert release.wait(30)
        real_lock(conn, gw_id)

    monkeypatch.setattr(db, "lock_connection", paused_lock)
    results: dict[str, int] = {}

    def do_pin() -> None:
        r = _client(engine).post(
            PIN,
            json={"gateway_connection_id": A, "note": "held"},
            headers={"Authorization": f"Bearer {DASH}"},
        )
        results["pin"] = r.status_code

    def post_v2() -> None:
        r = _client(engine).post(
            "/api/v1/incidents",
            json={**INCIDENT, "incident_version": 2},
            headers={"Authorization": f"Bearer {LIN}"},
        )
        results["v2"] = r.status_code

    tp = threading.Thread(target=do_pin)
    tp.start()
    assert inside.wait(10)  # the pin holds its locks now
    tv = threading.Thread(target=post_v2)
    tv.start()
    tv.join(timeout=1.0)
    assert tv.is_alive() and "v2" not in results  # waits behind the pin
    release.set()
    tp.join(timeout=30)
    tv.join(timeout=30)
    assert results["pin"] == 200 and results["v2"] in (200, 201)
    with engine.connect() as conn:
        versions = (
            conn.execute(
                select(db.incidents.c.incident_version).where(
                    db.incidents.c.incident_id == INC_ID
                )
            )
            .scalars()
            .all()
        )
    assert max(versions) == 2
    row = _row(engine)  # still only v1's row: the correlator has not run on v2
    assert (row.incident_version, row.state, row.gateway_connection_id) == (
        1,
        "matched",
        A,
    )


# ---------- P6: a pin carries to the next incident version ----------
def _post_version(engine, version: int) -> None:
    r = _client(engine).post(
        "/api/v1/incidents",
        json={**INCIDENT, "incident_version": version},
        headers={"Authorization": f"Bearer {LIN}"},
    )
    assert r.status_code in (200, 201), r.text


def _rows_by_version(engine) -> dict[int, Any]:
    t = db.incident_correlations
    with engine.connect() as conn:
        return {r.incident_version: r for r in conn.execute(select(t)).all()}


def _sweep(engine) -> dict[str, int]:
    return c.sweep(engine, now=HOST_T + timedelta(seconds=3), endpoint_ips=IPS)


def test_pin_is_carried_to_the_next_version(ambiguous) -> None:
    engine = ambiguous
    _add(engine, "bob", "responder")
    client = _client(engine)
    r = client.post(
        PIN,
        json={"gateway_connection_id": B, "note": "pcap"},
        headers=_login(client, "bob"),
    )
    assert r.status_code == 200, r.text
    _alert(engine, "alert-b-later", B)  # raised after the pin, before v2
    _post_version(engine, 2)
    with listening(engine, db.NOTIFY_EVENT) as events:
        assert _sweep(engine) == {"matched": 1}
    [event] = events  # the carried pin sends one incident.updated, as a match does
    assert event["type"] == "incident.updated" and event["id"] == INC_ID
    assert event["payload_summary"]["correlation"] == "matched"
    assert event["payload_summary"]["gateway_connection_id"] == B
    assert event["payload_summary"]["alerts_linked"] == 1
    v1, v2 = _rows_by_version(engine)[1], _rows_by_version(engine)[2]
    assert (v2.state, v2.gateway_connection_id, v2.basis) == ("matched", B, "inferred")
    assert v2.note == "analyst pinned by user:bob: pcap [carried from v1]"
    assert v2.score == v1.score and v2.candidates == v1.candidates
    assert _alerts(engine)["alert-b-later"] == INC_ID  # linked as on a match


def test_carried_note_names_the_originally_pinned_version(ambiguous) -> None:
    engine = ambiguous
    r = _client(engine).post(
        PIN,
        json={"gateway_connection_id": A, "note": "x"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 200, r.text
    _post_version(engine, 2)
    _sweep(engine)
    _post_version(engine, 3)
    _sweep(engine)
    v3 = _rows_by_version(engine)[3]
    assert v3.gateway_connection_id == A
    assert v3.note.endswith(": x [carried from v1]")
    assert "[carried from v2]" not in v3.note


def test_a_pending_newer_row_does_not_hide_the_pin(ambiguous) -> None:
    engine = ambiguous
    r = _client(engine).post(
        PIN,
        json={"gateway_connection_id": A, "note": "z"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 200, r.text
    _post_version(engine, 2)
    _sweep(engine)
    t = db.incident_correlations
    with engine.begin() as conn:  # v2 replaced before the correlator decided it
        conn.execute(
            update(t)
            .where(t.c.incident_version == 2)
            .values(state="pending", basis=None, note=None, gateway_connection_id=None)
        )
    _post_version(engine, 3)
    _sweep(engine)
    v3 = _rows_by_version(engine)[3]
    assert (v3.state, v3.gateway_connection_id, v3.basis) == ("matched", A, "inferred")
    assert v3.note.endswith(": z [carried from v1]")


def test_unpinned_ambiguous_is_not_carried(ambiguous) -> None:
    engine = ambiguous
    _post_version(engine, 2)
    assert _sweep(engine) == {"ambiguous": 1}
    assert _rows_by_version(engine)[2].state == "ambiguous"


def test_a_carried_pin_can_still_be_seen_as_inferred_in_the_view(ambiguous) -> None:
    engine = ambiguous
    r = _client(engine).post(
        PIN,
        json={"gateway_connection_id": A, "note": "y"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 200
    _post_version(engine, 2)
    _sweep(engine)
    view = _client(engine).get(
        f"/api/v1/incidents/{INC_ID}", headers={"Authorization": f"Bearer {DASH}"}
    )
    assert view.status_code == 200
    body = view.json()
    assert validate_against_schema("server_incident_view", body) == []
    [corr] = body["server"]["correlations"]
    assert corr["state"] == "matched" and corr["basis"] == "inferred"
    assert corr["note"].endswith("[carried from v1]")


def test_other_inferred_match_is_not_a_pin(ambiguous) -> None:
    engine = ambiguous
    t = db.incident_correlations
    with engine.begin() as conn:
        conn.execute(
            update(t).values(
                state="matched", gateway_connection_id=A, basis="inferred", note="other"
            )
        )
    _post_version(engine, 2)
    assert _sweep(engine) == {"ambiguous": 1}


def test_carry_after_a_pending_row_of_the_new_version(ambiguous) -> None:
    """v2 was pending first (e.g. gateway row late); its own pending row is not the
    previous version, so the v1 pin still carries when v2 turns ambiguous."""
    engine = ambiguous
    r = _client(engine).post(
        PIN,
        json={"gateway_connection_id": A, "note": "z"},
        headers={"Authorization": f"Bearer {DASH}"},
    )
    assert r.status_code == 200
    _post_version(engine, 2)
    v1 = _rows_by_version(engine)[1]
    with engine.begin() as conn:
        conn.execute(
            db.incident_correlations.insert().values(
                endpoint_id=v1.endpoint_id,
                incident_id=v1.incident_id,
                incident_version=2,
                connection_id=v1.connection_id,
                state="pending",
                updated_utc=HOST_T,
            )
        )
    assert _sweep(engine) == {"matched": 1}
    assert _rows_by_version(engine)[2].gateway_connection_id == A
