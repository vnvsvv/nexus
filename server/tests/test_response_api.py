"""Tests for R8a: POST/GET /api/v1/response/commands and the policy in server/response.py.

The contract fixtures (response_command_example.json, incident_linux_l1.json) are the
requests; nothing here runs nft (that is the R8c worker).
"""

from __future__ import annotations

import copy
import ipaddress
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from conftest import load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from nexus_contracts import ResponseCommand, validate_against_schema
from server import auth, db, manage, response
from server.api import create_app, hash_token
from server.config import Settings
from server.response import PolicyError, ResponseSettings

ORIGIN = "https://nexus-server:8443"
DASH = "dashtoken"
LIN_TOKEN = "linux-token"
PW = "correct horse battery"
CMDS = "/api/v1/response/commands"
INC = "/api/v1/incidents"
LIVE = ResponseSettings(force_dry_run=False)


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "SCRYPT_N", 2**10)
    auth._dummy_hash.cache_clear()


def _client(engine, cfg: ResponseSettings | None = None) -> TestClient:
    settings = Settings(
        db_url="unused",
        dashboard_token=DASH,
        allowed_origins=(ORIGIN,),
        response=cfg or ResponseSettings(),
    )
    return TestClient(create_app(engine, settings), base_url="https://testserver")


def _h(token: str = DASH) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _add(engine, username: str, role: str) -> int:
    now = datetime.now(timezone.utc)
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


def _login(c: TestClient, username: str) -> dict[str, str]:
    r = c.post(
        "/auth/login",
        json={"username": username, "password": PW},
        headers={"Origin": ORIGIN},
    )
    assert r.status_code == 200
    return {"X-CSRF-Token": r.json()["csrf_token"], "Origin": ORIGIN}


def _terminate() -> dict[str, Any]:
    return load_fixture("response_command_example.json")


def _block(action: str = "block_destination", **params: Any) -> dict[str, Any]:
    body = copy.deepcopy(_terminate())
    body.update(target_kind="gateway", endpoint_id=None, action=action)
    p: dict[str, Any] = {"protocol": "TCP", "dst_ip": "192.168.20.10", "dst_port": 8443}
    if action == "block_connection":
        p.update(src_ip="192.168.10.10", src_port=45512)
    p.update(params)
    body["params"] = {k: v for k, v in p.items() if v is not None}
    return body


@pytest.fixture()
def setup(engine) -> Any:
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert().values(
                endpoint_id="linux-vm-01", os="linux", token_hash=hash_token(LIN_TOKEN)
            )
        )
    c = _client(engine)
    r = c.post(INC, json=load_fixture("incident_linux_l1.json"), headers=_h(LIN_TOKEN))
    assert r.json()["status"] == "stored"
    return engine


def _rows(engine) -> list[Any]:
    with engine.connect() as conn:
        return conn.execute(
            select(db.response_commands).order_by(db.response_commands.c.created_utc)
        ).all()


# ---------- pure policy ----------


@pytest.mark.parametrize(
    "ip,reason",
    [
        ("192.168.10.1", "gateway address"),
        ("192.168.56.10", "protected network"),
        ("127.0.0.1", "not a unicast"),
        ("224.0.0.1", "not a unicast"),
        ("169.254.1.1", "not a unicast"),
        ("0.0.0.0", "not a unicast"),
        ("255.255.255.255", "not a unicast"),
        ("192.168.20.255", "not a host address"),
        ("192.168.20.0", "not a host address"),
        ("8.8.8.8", "outside NEXUS_RESPONSE_ALLOWED_CIDRS"),
        ("fe80::1", "not an IPv4 address"),
        ("192.168.020.10", "not an IPv4 address"),
        ("192.168.20.10; rm -rf /", "not an IPv4 address"),
    ],
)
def test_check_ip_refuses(ip: str, reason: str) -> None:
    with pytest.raises(PolicyError) as exc:
        response.check_ip(ip, ResponseSettings())
    assert reason in exc.value.reason


def test_broad_cidr_still_refuses_lab_broadcast() -> None:
    cfg = ResponseSettings(allowed_cidrs=(ipaddress.IPv4Network("192.168.0.0/16"),))
    for ip in ("192.168.20.255", "192.168.10.0"):
        with pytest.raises(PolicyError, match="not a host address"):
            response.check_ip(ip, cfg)


def test_empty_gateway_ips_refused() -> None:
    with pytest.raises(RuntimeError, match="NEXUS_GATEWAY_IPS"):
        ResponseSettings.from_env({"NEXUS_GATEWAY_IPS": " "})
    with pytest.raises(RuntimeError, match="NEXUS_GATEWAY_IPS"):
        ResponseSettings.from_env({"NEXUS_GATEWAY_IPS": " , ,"})


def test_check_ip_accepts_lab_hosts() -> None:
    assert response.check_ip("192.168.20.10", ResponseSettings()) == "192.168.20.10"
    assert response.check_ip("192.168.10.10", ResponseSettings()) == "192.168.10.10"


def test_settings_from_env() -> None:
    cfg = ResponseSettings.from_env({})
    assert cfg.force_dry_run is True and cfg.default_timeout_s == 600
    assert cfg.max_active_blocks == 20 and cfg.rate_per_minute == 10
    cfg = ResponseSettings.from_env(
        {
            "NEXUS_RESPONSE_DRY_RUN": "false",
            "NEXUS_GATEWAY_IPS": "10.0.0.1",
            "NEXUS_RESPONSE_ALLOWED_CIDRS": "10.0.0.0/8",
        }
    )
    assert cfg.force_dry_run is False and cfg.gateway_ips == frozenset({"10.0.0.1"})
    for bad in (
        {"NEXUS_RESPONSE_DRY_RUN": "maybe"},
        {"NEXUS_RESPONSE_RATE_PER_MIN": "0"},
    ):
        with pytest.raises(RuntimeError):
            ResponseSettings.from_env(bad)


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"target_kind": "endpoint"}, "needs target_kind=gateway"),
        ({"endpoint_id": "linux-vm-01"}, "no endpoint_id"),
        ({"params": {"protocol": "TCP", "dst_ip": "192.168.20.10"}}, "needs params"),
        (
            {
                "params": {
                    "protocol": "TCP",
                    "dst_ip": "192.168.20.10",
                    "dst_port": 1,
                    "pid": 1,
                }
            },
            "does not take params pid",
        ),
    ],
)
def test_check_shape(change: dict[str, Any], reason: str) -> None:
    body = {**_block(), **change}
    with pytest.raises(PolicyError) as exc:
        response.check_shape(ResponseCommand.model_validate(body))
    assert reason in exc.value.reason


def test_block_params_fill_timeout_and_check_ports() -> None:
    out = response.check_block_params(
        "block_connection", _block("block_connection")["params"], ResponseSettings()
    )
    assert out == {
        "protocol": "TCP",
        "src_ip": "192.168.10.10",
        "src_port": 45512,
        "dst_ip": "192.168.20.10",
        "dst_port": 8443,
        "timeout_seconds": 600,
    }
    with pytest.raises(PolicyError, match="dst_port"):
        response.check_block_params(
            "block_destination", _block(dst_port=0)["params"], ResponseSettings()
        )


# ---------- POST /response/commands ----------


@requires_db
def test_requested_by_is_set_by_server_not_client(setup) -> None:
    """Anas's R8 requirement: client requested_by (and id, time, status) are ignored."""
    engine = setup
    bob = _add(engine, "bob", "responder")
    c = _client(engine)
    body = _block()
    body.update(
        command_id="cmd-forged",
        requested_by="user:anas",
        created_utc="2020-01-01T00:00:00.000Z",
        status="completed",
    )
    r = c.post(CMDS, json=body, headers=_login(c, "bob"))
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["requested_by"] == "user:bob"
    assert out["command_id"] != "cmd-forged" and out["command_id"].startswith("cmd-")
    assert out["created_utc"] != "2020-01-01T00:00:00.000Z"
    assert out["status"] == "queued"
    assert validate_against_schema("response_command", out) == []
    (row,) = _rows(engine)
    assert row.requested_by == "user:bob" and row.analyst_id == bob
    assert row.command_id == out["command_id"]

    r = _client(engine).post(CMDS, json=body, headers=_h())
    assert r.status_code == 201
    assert r.json()["requested_by"] == "user:dashboard-token"
    assert _rows(engine)[1].analyst_id is None


@requires_db
def test_viewer_csrf_and_endpoint_token_refused(setup) -> None:
    engine = setup
    _add(engine, "alice", "viewer")
    _add(engine, "bob", "responder")
    c = _client(engine)
    r = c.post(CMDS, json=_block(), headers=_login(c, "alice"))
    assert r.status_code == 403 and r.json() == {"error": "forbidden"}
    c = _client(engine)
    _login(c, "bob")
    r = c.post(CMDS, json=_block(), headers={"Origin": ORIGIN})  # no CSRF token
    assert r.status_code == 403 and r.json() == {"error": "csrf check failed"}
    r = _client(engine).post(CMDS, json=_block(), headers=_h(LIN_TOKEN))
    assert r.status_code == 401
    assert _rows(engine) == []


@requires_db
def test_schema_violation_is_400(setup) -> None:
    body = _block()
    body["action"] = "run_shell"
    r = _client(setup).post(CMDS, json=body, headers=_h())
    assert r.status_code == 400 and r.json()["error"] == "schema validation failed"


@requires_db
def test_dry_run_forced_by_gateway(setup) -> None:
    _add(setup, "bob", "responder")
    body = _block()
    body["dry_run"] = False
    r = _client(setup).post(CMDS, json=body, headers=_h())
    assert r.status_code == 201 and r.json()["dry_run"] is True
    live = _client(setup, LIVE)
    r = live.post(CMDS, json=body, headers=_login(live, "bob"))
    assert r.status_code == 201 and r.json()["dry_run"] is False
    body["dry_run"] = True  # a client may always ask for a dry run
    r = live.post(CMDS, json=body, headers=_login(live, "bob"))
    assert r.json()["dry_run"] is True


@requires_db
def test_dashboard_token_may_only_create_dry_runs(setup) -> None:
    """Review on #39 (answer 7): the shared token names no person."""
    body = {**_block(), "dry_run": False}
    r = _client(setup, LIVE).post(CMDS, json=body, headers=_h())
    assert r.status_code == 403 and "only create dry runs" in r.json()["details"][0]
    assert _rows(setup) == []
    body["dry_run"] = True
    assert _client(setup, LIVE).post(CMDS, json=body, headers=_h()).status_code == 201


@requires_db
def test_nul_in_ids_is_400_not_500(setup) -> None:
    body = _block()
    body["incident_id"] = "linux-vm-01:INC\u0000x"
    r = _client(setup).post(CMDS, json=body, headers=_h())
    assert r.status_code == 400 and r.json()["error"] == "payload rejected"
    body = _block("unblock")
    body["params"] = {"block_id": "cmd-a\u0000"}
    r = _client(setup).post(CMDS, json=body, headers=_h())
    assert r.status_code == 400


@requires_db
def test_terminate_refuses_protected_pid(setup) -> None:
    with setup.begin() as conn:
        doc = conn.execute(select(db.incidents.c.document)).scalar_one()
        for n in doc["process_nodes"]:
            if n["process_instance_id"] == "linux-vm-01:exec-curl01":
                n["pid"] = 1
        conn.execute(update(db.incidents).values(document=doc))
    body = _terminate()
    del body["params"]["pid"], body["params"]["binary"]
    r = _client(setup).post(CMDS, json=body, headers=_h())
    assert r.status_code == 400 and "protected pid" in r.json()["details"][0]


@requires_db
def test_block_stored_normalized_with_default_timeout(setup) -> None:
    r = _client(setup).post(CMDS, json=_block("block_connection"), headers=_h())
    assert r.status_code == 201
    assert r.json()["params"] == {
        "protocol": "TCP",
        "src_ip": "192.168.10.10",
        "src_port": 45512,
        "dst_ip": "192.168.20.10",
        "dst_port": 8443,
        "timeout_seconds": 600,
    }
    assert "endpoint_id" not in r.json()


@requires_db
@pytest.mark.parametrize(
    "body,reason",
    [
        (_block(dst_ip="192.168.20.1"), "gateway address"),
        (_block(dst_ip="192.168.56.1"), "protected network"),
        (_block(dst_ip="1.1.1.1"), "outside NEXUS_RESPONSE_ALLOWED_CIDRS"),
        (_block("block_connection", src_ip="127.0.0.1"), "not a unicast"),
        (_block(dst_port=70000), "dst_port"),
        ({**_block(), "endpoint_id": "linux-vm-01"}, "no endpoint_id"),
        ({**_block(), "incident_id": "linux-vm-01:INC-nope"}, "incident not found"),
    ],
)
def test_block_rejections(setup, body: dict[str, Any], reason: str) -> None:
    r = _client(setup).post(CMDS, json=body, headers=_h())
    assert r.status_code == 400, r.text
    assert r.json()["error"] == "response command rejected"
    assert reason in r.json()["details"][0]
    assert _rows(setup) == []


@requires_db
def test_terminate_takes_pid_and_binary_from_incident(setup) -> None:
    body = _terminate()
    del body["params"]["pid"], body["params"]["binary"]
    r = _client(setup).post(CMDS, json=body, headers=_h())
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["target_kind"] == "endpoint" and out["endpoint_id"] == "linux-vm-01"
    assert out["params"] == {
        "process_instance_id": "linux-vm-01:exec-curl01",
        "pid": 4215,
        "binary": "/usr/bin/curl",
    }
    r = _client(setup).post(
        CMDS, json=_terminate(), headers=_h()
    )  # fixture: same values
    assert r.status_code == 201


@requires_db
@pytest.mark.parametrize(
    "change,reason",
    [
        (
            {"params": {"process_instance_id": "linux-vm-01:exec-curl01", "pid": 1}},
            "pid does not match",
        ),
        (
            {
                "params": {
                    "process_instance_id": "linux-vm-01:exec-curl01",
                    "binary": "/bin/sh",
                }
            },
            "binary does not match",
        ),
        ({"params": {"process_instance_id": "linux-vm-01:exec-nope"}}, "not a process"),
        ({"incident_id": None}, "needs incident_id"),
        ({"endpoint_id": None}, "needs endpoint_id"),
        ({"endpoint_id": "windows-vm-01"}, "not found on that endpoint"),
        ({"target_kind": "gateway", "endpoint_id": None}, "needs target_kind=endpoint"),
    ],
)
def test_terminate_rejections(setup, change: dict[str, Any], reason: str) -> None:
    body = {**_terminate(), **change}
    r = _client(setup).post(CMDS, json=body, headers=_h())
    assert r.status_code == 400, r.text
    assert reason in r.json()["details"][0]


@requires_db
def test_unblock_copies_tuple_from_block(setup) -> None:
    c = _client(setup)
    block = c.post(CMDS, json=_block("block_connection"), headers=_h()).json()
    body = _block("unblock")
    body["params"] = {"block_id": block["command_id"]}
    r = c.post(CMDS, json=body, headers=_h())
    assert r.status_code == 201, r.text
    assert r.json()["params"] == {
        "block_id": block["command_id"],
        "protocol": "TCP",
        "src_ip": "192.168.10.10",
        "src_port": 45512,
        "dst_ip": "192.168.20.10",
        "dst_port": 8443,
    }
    for bad in ("cmd-unknown", r.json()["command_id"]):  # unknown, or not a block
        body["params"] = {"block_id": bad}
        r2 = c.post(CMDS, json=body, headers=_h())
        assert r2.status_code == 400 and "not a block" in r2.json()["details"][0]
    body["params"] = {"block_id": block["command_id"], "dst_port": 1}
    r3 = c.post(CMDS, json=body, headers=_h())
    assert r3.status_code == 400 and "does not take params" in r3.json()["details"][0]


@requires_db
def test_notify_sent_with_command_id(setup) -> None:
    raw = setup.raw_connection()
    try:
        pg = raw.driver_connection
        pg.autocommit = True
        pg.execute(f"LISTEN {response.NOTIFY_RESPONSE}")
        out = _client(setup).post(CMDS, json=_block(), headers=_h()).json()
        notes = list(pg.notifies(timeout=2, stop_after=1))
    finally:
        raw.close()
    assert [n.payload for n in notes] == [out["command_id"]]


@requires_db
def test_rate_limit_per_requester(setup) -> None:
    cfg = ResponseSettings(rate_per_minute=2)
    _add(setup, "bob", "responder")
    c = _client(setup, cfg)
    for _ in range(2):
        assert c.post(CMDS, json=_block(), headers=_h()).status_code == 201
    r = c.post(CMDS, json=_block(), headers=_h())
    assert r.status_code == 429 and "rate limit" in r.json()["details"][0]
    b = _client(setup, cfg)  # another requester has its own budget
    assert b.post(CMDS, json=_block(), headers=_login(b, "bob")).status_code == 201
    with setup.begin() as conn:  # a minute later the budget is back
        conn.execute(
            update(db.response_commands).values(
                created_utc=db.response_commands.c.created_utc - timedelta(minutes=2)
            )
        )
    assert c.post(CMDS, json=_block(), headers=_h()).status_code == 201


@requires_db
def test_active_block_cap(setup) -> None:
    cfg = ResponseSettings(
        force_dry_run=False, max_active_blocks=2, rate_per_minute=100
    )
    _add(setup, "bob", "responder")
    c = _client(setup, cfg)
    h = _login(c, "bob")

    def live(port: int) -> dict[str, Any]:
        return {**_block(dst_port=port), "dry_run": False}

    def unblock(block_id: str, dry_run: bool) -> str:
        body = {**_block("unblock"), "dry_run": dry_run}
        body["params"] = {"block_id": block_id}
        r = c.post(CMDS, json=body, headers=h)
        assert r.status_code == 201, r.text
        return r.json()["command_id"]

    ids = [
        c.post(CMDS, json=live(p), headers=h).json()["command_id"] for p in (1001, 1002)
    ]
    r = c.post(CMDS, json=live(1003), headers=h)
    assert r.status_code == 429 and "too many active blocks" in r.json()["details"][0]
    dry = _block(dst_port=1003)  # fixture dry_run=true: not counted, not capped
    assert c.post(CMDS, json=dry, headers=h).status_code == 201
    # Review on #39: a dry-run unblock unblocks nothing, so it frees nothing.
    unblock(ids[0], dry_run=True)
    assert c.post(CMDS, json=live(1003), headers=h).status_code == 429
    # Nor does a live unblock that ended denied or failed.
    for end in ("denied", "failed"):
        un = unblock(ids[0], dry_run=False)
        with setup.begin() as conn:
            conn.execute(
                db.response_results.insert().values(
                    command_id=un,
                    executed_utc=datetime.now(timezone.utc),
                    status=end,
                    detail={"reason": "test"},
                    executor="gateway",
                )
            )
        assert c.post(CMDS, json=live(1003), headers=h).status_code == 429
    # A live unblock (pending or executed) frees the slot.
    unblock(ids[0], dry_run=False)
    assert c.post(CMDS, json=live(1003), headers=h).status_code == 201
    # A denied block and an expired one do not count either.
    with setup.begin() as conn:
        conn.execute(
            db.response_results.insert().values(
                command_id=ids[1],
                executed_utc=datetime.now(timezone.utc),
                status="denied",
                detail={"reason": "test"},
                executor="gateway",
            )
        )
    assert c.post(CMDS, json=live(1004), headers=h).status_code == 201
    assert c.post(CMDS, json=live(1005), headers=h).status_code == 429
    # Lifetime counts from execution: an old block executed just now still counts.
    with setup.begin() as conn:
        conn.execute(
            update(db.response_commands)
            .where(db.response_commands.c.dry_run.is_(False))
            .values(created_utc=db.response_commands.c.created_utc - timedelta(hours=1))
        )
        last = conn.execute(
            select(db.response_commands.c.command_id).where(
                db.response_commands.c.params["dst_port"].as_integer() == 1004
            )
        ).scalar_one()
        conn.execute(
            db.response_results.insert().values(
                command_id=last,
                executed_utc=datetime.now(timezone.utc),
                status="executed",
                detail={},
                executor="gateway",
            )
        )
    with setup.connect() as conn:
        assert response.active_blocks(conn, datetime.now(timezone.utc)) == 1


@requires_db
def test_dashboard_token_account_disables_route(setup, capsys) -> None:
    ok, report = manage.check_response(setup)
    assert ok and "dashboard-token analyst rows: 0" in report
    with setup.begin() as conn:  # created directly: create-analyst refuses this name
        now = datetime.now(timezone.utc)
        conn.execute(
            db.analysts.insert().values(
                username="dashboard-token",
                password_hash="x",
                role="responder",
                created_utc=now,
                password_changed_utc=now,
            )
        )
    r = _client(setup).post(CMDS, json=_block(), headers=_h())
    assert r.status_code == 503 and "deploy check" in r.json()["error"]
    assert _rows(setup) == []
    ok, report = manage.check_response(setup)
    assert not ok and "username=dashboard-token" in report and "FAIL" in report


# ---------- GET /response/commands ----------


@requires_db
def test_history_newest_first_with_results(setup) -> None:
    _add(setup, "alice", "viewer")
    c = _client(setup)
    first = c.post(CMDS, json=_terminate(), headers=_h()).json()
    second = c.post(CMDS, json=_block(), headers=_h()).json()
    res = load_fixture("response_result_example.json")
    res["command_id"] = first["command_id"]
    with setup.begin() as conn:
        conn.execute(
            db.response_results.insert().values(
                **{**res, "executed_utc": db.parse_utc(res["executed_utc"])}
            )
        )
    v = _client(setup)
    _login(v, "alice")  # viewers may read the history
    items = v.get(CMDS).json()
    assert [i["command"]["command_id"] for i in items] == [
        second["command_id"],
        first["command_id"],
    ]
    assert "result" not in items[0] and items[1]["result"] == res
    for i in items:
        assert validate_against_schema("response_command", i["command"]) == []
    assert len(c.get(CMDS, params={"limit": 1}, headers=_h()).json()) == 1
    assert c.get(CMDS, params={"limit": 0}, headers=_h()).status_code == 400
    assert c.get(CMDS, headers=_h(LIN_TOKEN)).status_code == 401
    # The incident view shows the same history.
    view = c.get(f"{INC}/{first['incident_id']}", headers=_h()).json()
    assert [h["command"]["command_id"] for h in view["server"]["response_history"]] == [
        first["command_id"],
        second["command_id"],
    ]
    assert validate_against_schema("server_incident_view", view) == []


@requires_db
def test_create_all_adds_analyst_id_to_old_table(engine) -> None:
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE response_commands DROP COLUMN analyst_id")
    db.create_all(engine)
    db.create_all(engine)  # idempotent
    with engine.connect() as conn:
        cols = conn.exec_driver_sql(
            "SELECT column_name FROM information_schema.columns"
            " WHERE table_name = 'response_commands' AND table_schema = current_schema()"
        ).scalars()
        assert "analyst_id" in set(cols)
