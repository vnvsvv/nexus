"""Tests for R8b: the agent side of the command queue (contracts/openapi.yaml):
GET /endpoints/{id}/commands and POST /commands/{id}/result, with the contract fixtures
response_command_example.json and response_result_example.json."""

from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import pytest
from conftest import load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from nexus_contracts import validate_against_schema
from server import db, response
from server.api import create_app, hash_token
from server.config import Settings
from server.response import ResponseSettings

DASH = "dashtoken"
LIN = "linux-token"
WIN = "windows-token"
CMDS = "/api/v1/response/commands"
POLL = "/api/v1/endpoints/linux-vm-01/commands"


def _h(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _result_url(command_id: str) -> str:
    return f"/api/v1/commands/{command_id}/result"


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
                },
                {
                    "endpoint_id": "windows-vm-01",
                    "os": "windows",
                    "token_hash": hash_token(WIN),
                },
            ],
        )
    c = TestClient(create_app(engine, Settings(db_url="unused", dashboard_token=DASH)))
    r = c.post(
        "/api/v1/incidents",
        json=load_fixture("incident_linux_l1.json"),
        headers=_h(LIN),
    )
    assert r.json()["status"] == "stored"
    return c


def _queue(c: TestClient) -> str:
    r = c.post(
        CMDS, json=load_fixture("response_command_example.json"), headers=_h(DASH)
    )
    assert r.status_code == 201, r.text
    return r.json()["command_id"]


def _result(command_id: str, **change: Any) -> dict[str, Any]:
    res = load_fixture("response_result_example.json")
    res["command_id"] = command_id
    res.update(change)
    return res


def _status(engine, command_id: str) -> str:
    with engine.connect() as conn:
        return conn.execute(
            select(db.response_commands.c.status).where(
                db.response_commands.c.command_id == command_id
            )
        ).scalar_one()


@requires_db
def test_poll_delivers_once_in_order(client, engine) -> None:
    first, second = _queue(client), _queue(client)
    r = client.get(POLL, headers=_h(LIN))
    assert r.status_code == 200
    got = r.json()
    assert [c["command_id"] for c in got] == [first, second]
    for c in got:
        assert validate_against_schema("response_command", c) == []
        assert (
            c["status"] == "delivered" and c["requested_by"] == "user:dashboard-token"
        )
        assert c["params"] == {
            "process_instance_id": "linux-vm-01:exec-curl01",
            "pid": 4215,
            "binary": "/usr/bin/curl",
        }
    assert client.get(POLL, headers=_h(LIN)).json() == []
    assert _status(engine, first) == "delivered"


@requires_db
def test_poll_only_own_endpoint(client) -> None:
    _queue(client)
    for token in (WIN, DASH):
        assert client.get(POLL, headers=_h(token)).status_code == 401
    assert (
        client.get("/api/v1/endpoints/windows-vm-01/commands", headers=_h(WIN)).json()
        == []
    )
    assert len(client.get(POLL, headers=_h(LIN)).json()) == 1


@requires_db
def test_poll_skips_gateway_and_expired_commands(client, engine) -> None:
    old = _queue(client)
    with engine.begin() as conn:
        conn.execute(
            update(db.response_commands)
            .where(db.response_commands.c.command_id == old)
            .values(
                created_utc=db.response_commands.c.created_utc - timedelta(seconds=301)
            )
        )
    block = load_fixture("response_command_example.json")
    block.update(target_kind="gateway", endpoint_id=None, action="block_destination")
    block["params"] = {"protocol": "TCP", "dst_ip": "192.168.20.10", "dst_port": 8443}
    assert client.post(CMDS, json=block, headers=_h(DASH)).status_code == 201
    assert client.get(POLL, headers=_h(LIN)).json() == []
    assert _status(engine, old) == "queued"


@requires_db
def test_result_recorded_and_completes_command(client, engine) -> None:
    cid = _queue(client)
    client.get(POLL, headers=_h(LIN))
    res = _result(cid)
    r = client.post(_result_url(cid), json=res, headers=_h(LIN))
    assert r.status_code == 200 and r.json() == {
        "status": "recorded",
        "command_id": cid,
    }
    assert _status(engine, cid) == "completed"
    # Same result again (agent retry) is fine; a different one is a conflict.
    r = client.post(_result_url(cid), json=res, headers=_h(LIN))
    assert r.status_code == 200 and r.json()["status"] == "duplicate"
    r = client.post(
        _result_url(cid), json={**res, "status": "executed"}, headers=_h(LIN)
    )
    assert r.status_code == 409
    items = client.get(CMDS, headers=_h(DASH)).json()
    assert items[0]["command"]["status"] == "completed" and items[0]["result"] == res


@requires_db
def test_result_checks(client) -> None:
    cid = _queue(client)
    # Not delivered yet.
    r = client.post(_result_url(cid), json=_result(cid), headers=_h(LIN))
    assert r.status_code == 409 and "not delivered" in r.json()["error"]
    client.get(POLL, headers=_h(LIN))
    cases = [
        (
            _result_url(cid),
            _result(cid, executor="windows-vm-01"),
            WIN,
            404,
        ),  # not its command
        (_result_url(cid), _result(cid), DASH, 401),  # not an endpoint token
        (_result_url("cmd-nope"), _result("cmd-nope"), LIN, 404),
        (_result_url(cid), _result("cmd-other"), LIN, 400),  # id differs from URL
        (_result_url(cid), _result(cid, executor="windows-vm-01"), LIN, 400),
        (_result_url(cid), _result(cid, status="exploded"), LIN, 400),
    ]
    for url, body, token, status in cases:
        r = client.post(url, json=body, headers=_h(token))
        assert r.status_code == status, (body, token, r.text)
    assert (
        client.post(_result_url(cid), json=_result(cid), headers=_h(LIN)).status_code
        == 200
    )


@requires_db
def test_poll_and_result_notify_sse_event(client, engine) -> None:
    cid = _queue(client)
    raw = engine.raw_connection()
    try:
        pg = raw.driver_connection
        pg.autocommit = True
        pg.execute(f"LISTEN {response.NOTIFY_EVENT}")
        client.get(POLL, headers=_h(LIN))
        client.post(_result_url(cid), json=_result(cid), headers=_h(LIN))
        notes = list(pg.notifies(timeout=2, stop_after=2))
    finally:
        raw.close()
    payloads = [json.loads(n.payload) for n in notes]
    assert [p["type"] for p in payloads] == ["response.updated"] * 2
    assert [p["payload_summary"]["status"] for p in payloads] == [
        "delivered",
        "completed",
    ]
    assert all(p["id"] == cid for p in payloads)


@requires_db
def test_forced_dry_run_applies_at_delivery(client, engine) -> None:
    """Anas, review of #40: a live command queued before NEXUS_RESPONSE_DRY_RUN went back
    to true is delivered, and stored, as a dry run."""
    rc = db.response_commands
    cid = _queue(client)
    with engine.begin() as conn:
        conn.execute(update(rc).where(rc.c.command_id == cid).values(dry_run=False))
    (got,) = client.get(POLL, headers=_h(LIN)).json()  # app default: forced dry-run
    assert got["command_id"] == cid and got["dry_run"] is True
    with engine.connect() as conn:
        stored = conn.execute(select(rc.c.dry_run).where(rc.c.command_id == cid))
        assert stored.scalar_one() is True
    # Without the forced switch, a live command stays live.
    live = TestClient(
        create_app(
            engine,
            Settings(
                db_url="unused",
                dashboard_token=DASH,
                response=ResponseSettings(force_dry_run=False),
            ),
        )
    )
    cid2 = _queue(client)
    with engine.begin() as conn:
        conn.execute(update(rc).where(rc.c.command_id == cid2).values(dry_run=False))
    (got2,) = live.get(POLL, headers=_h(LIN)).json()
    assert got2["command_id"] == cid2 and got2["dry_run"] is False


@requires_db
def test_ignored_created_utc_with_offset_accepted(client) -> None:
    """Anas, review of #39: the server ignores the client's created_utc, so a valid
    +00:00 form is not refused."""
    body = load_fixture("response_command_example.json")
    body["created_utc"] = "2026-12-01T10:00:00.000+00:00"
    r = client.post(CMDS, json=body, headers=_h(DASH))
    assert r.status_code == 201, r.text
    assert r.json()["created_utc"].endswith("Z")
