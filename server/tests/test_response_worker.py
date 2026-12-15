"""Tests for the nexus-response worker (R8c), with a fake runner instead of nft/conntrack.

Commands are created through the real API route (R8a), so the worker sees exactly what
nexus-api stores. Nothing here runs a real command.
"""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from conftest import load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import select, update

from nexus_contracts import validate_against_schema
from server import auth, db, response
from server.api import create_app, hash_token
from server.config import Settings
from server.response import ResponseSettings

DASH = "dashtoken"
ORIGIN = "https://nexus-server:8443"
PW = "correct horse battery"
CMDS = "/api/v1/response/commands"
LIVE = ResponseSettings(force_dry_run=False)
DRY = ResponseSettings()
ELEMENT = "{ 192.168.20.10 . tcp . 8443 timeout 600s }"
NFT_ADD = ["nft", "add", "element", "inet", "nexus", "nexus_block_dst", ELEMENT]
NFT_DEL = [
    "nft", "delete", "element", "inet", "nexus", "nexus_block_dst",
    "{ 192.168.20.10 . tcp . 8443 }",
]  # fmt: skip


class FakeRunner:
    """Records every argv; answers from a {argv[1]: (rc, stderr)} table or raises."""

    def __init__(self, answers: dict[str, tuple[int, str]] | None = None, exc=None):
        self.calls: list[list[str]] = []
        self.answers = answers or {}
        self.exc = exc

    def __call__(self, argv: list[str]) -> subprocess.CompletedProcess:
        assert isinstance(argv, list) and all(isinstance(a, str) for a in argv)
        self.calls.append(argv)
        if self.exc is not None:
            raise self.exc
        rc, err = self.answers.get(argv[1], (0, ""))
        return subprocess.CompletedProcess(argv, rc, "", err)


def _block(action: str = "block_destination", dry_run: bool = False) -> dict[str, Any]:
    body = load_fixture("response_command_example.json")
    body.update(target_kind="gateway", endpoint_id=None, action=action, dry_run=dry_run)
    body["params"] = {"protocol": "TCP", "dst_ip": "192.168.20.10", "dst_port": 8443}
    if action == "block_connection":
        body["params"].update(src_ip="192.168.10.10", src_port=45512)
    return body


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(auth, "SCRYPT_N", 2**10)
    auth._dummy_hash.cache_clear()


@pytest.fixture()
def api(engine) -> TestClient:
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert().values(
                endpoint_id="linux-vm-01", os="linux", token_hash=hash_token("lin")
            )
        )
    now = datetime.now(UTC)
    with engine.begin() as conn:
        conn.execute(
            db.analysts.insert().values(
                username="bob",
                password_hash=auth.hash_password(PW),
                role="responder",
                created_utc=now,
                password_changed_utc=now,
            )
        )
    settings = Settings(
        db_url="unused",
        dashboard_token=DASH,
        allowed_origins=(ORIGIN,),
        response=LIVE,
    )
    c = TestClient(create_app(engine, settings), base_url="https://testserver")
    inc = load_fixture("incident_linux_l1.json")
    assert c.post("/api/v1/incidents", json=inc, headers=_h("lin")).status_code == 200
    r = c.post(
        "/auth/login",
        json={"username": "bob", "password": PW},
        headers={"Origin": ORIGIN},
    )
    assert r.status_code == 200
    c.headers.update({"X-CSRF-Token": r.json()["csrf_token"], "Origin": ORIGIN})
    return c


def _h(token: str = DASH) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _post(api: TestClient, body: dict[str, Any]) -> str:
    r = api.post(CMDS, json=body)  # as responder bob (session cookie + CSRF)
    assert r.status_code == 201, r.text
    return r.json()["command_id"]


def _unblock(api: TestClient, block_id: str) -> str:
    body = _block("unblock")
    body["params"] = {"block_id": block_id}
    return _post(api, body)


def _history(api: TestClient) -> dict[str, dict[str, Any]]:
    return {h["command"]["command_id"]: h for h in api.get(CMDS, headers=_h()).json()}


# ---------- pure ----------


def test_argv_builders() -> None:
    p = _block("block_connection")["params"]
    assert response.nft_add_argv(p, 600) == NFT_ADD
    assert response.nft_delete_argv(p) == NFT_DEL
    assert response.check_argv(NFT_ADD) == ["nft", "--check", *NFT_ADD[1:]]


def test_execute_missing_binary_is_failed_not_crash() -> None:
    p = {**_block()["params"], "timeout_seconds": 600}
    status, detail = response.execute(
        "block_destination", p, False, FakeRunner(exc=FileNotFoundError("nft"))
    )
    assert status == "failed" and "FileNotFoundError" in detail["error"]
    status, detail = response.execute(
        "block_destination",
        p,
        False,
        FakeRunner(exc=subprocess.TimeoutExpired(["nft"], 5)),
    )
    assert status == "failed" and "TimeoutExpired" in detail["error"]


# ---------- worker against the database ----------


@requires_db
def test_block_destination_live(api, engine) -> None:
    cid = _post(api, _block())
    run = FakeRunner()
    assert response.sweep(engine, LIVE, run) == {"gateway": 1}
    assert run.calls == [NFT_ADD]
    h = _history(api)[cid]
    assert h["command"]["status"] == "completed"
    res = h["result"]
    assert validate_against_schema("response_result", res) == []
    assert res["status"] == "executed" and res["executor"] == "gateway"
    assert res["detail"]["argv"] == NFT_ADD and res["detail"]["block_id"] == cid
    assert response.sweep(engine, LIVE, run) == {}  # nothing left, nothing re-run
    assert len(run.calls) == 1


@requires_db
def test_block_connection_blocks_the_destination(api, engine) -> None:
    """Review on #39 (answer 2): same element as block_destination, no conntrack."""
    cid = _post(api, _block("block_connection"))
    run = FakeRunner()
    response.sweep(engine, LIVE, run)
    assert run.calls == [NFT_ADD]
    res = _history(api)[cid]["result"]
    assert res["status"] == "executed" and res["detail"]["block_id"] == cid


@requires_db
def test_dry_run_only_checks(api, engine) -> None:
    cid = _post(api, _block("block_connection", dry_run=True))
    run = FakeRunner()
    response.sweep(engine, LIVE, run)
    assert run.calls == [["nft", "--check", *NFT_ADD[1:]]]  # never a real add
    res = _history(api)[cid]["result"]
    assert res["status"] == "dry_run" and res["detail"]["check"] == "ok"
    # A gateway in forced dry-run mode overrides a stored live command.
    cid2 = _post(api, _block())
    run2 = FakeRunner({"--check": (1, "Error: No such file or directory; set")})
    response.sweep(engine, DRY, run2)
    assert run2.calls == [["nft", "--check", *NFT_ADD[1:]]]
    res2 = _history(api)[cid2]["result"]
    assert res2["status"] == "dry_run" and "No such file" in res2["detail"]["check"]


@requires_db
def test_nft_failure_is_failed(api, engine) -> None:
    cid = _post(api, _block())
    response.sweep(
        engine, LIVE, FakeRunner({"add": (1, "Error: Could not process rule")})
    )
    res = _history(api)[cid]["result"]
    assert res["status"] == "failed" and "Could not process" in res["detail"]["error"]


@requires_db
def test_unblock_and_already_expired(api, engine) -> None:
    block = _post(api, _block())
    response.sweep(engine, LIVE, FakeRunner())
    un = _unblock(api, block)
    run = FakeRunner()
    response.sweep(engine, LIVE, run)
    assert run.calls == [NFT_DEL]
    res = _history(api)[un]["result"]
    assert res["status"] == "executed" and res["detail"]["block_id"] == block
    un2 = _unblock(api, block)
    response.sweep(
        engine, LIVE, FakeRunner({"delete": (1, "Error: No such file or directory")})
    )
    res2 = _history(api)[un2]["result"]
    assert (
        res2["status"] == "executed" and res2["detail"]["reason"] == "already expired"
    )


@requires_db
def test_recheck_denies_row_written_around_the_api(api, engine) -> None:
    """A row inserted directly (not through nexus-api) with a gateway IP is denied."""
    now = datetime.now(UTC)
    with engine.begin() as conn:
        conn.execute(
            db.response_commands.insert().values(
                command_id="cmd-direct",
                target_kind="gateway",
                action="block_destination",
                params={"protocol": "TCP", "dst_ip": "192.168.10.1", "dst_port": 22},
                requested_by="user:mallory",
                created_utc=now,
                status="queued",
                dry_run=False,
            )
        )
    run = FakeRunner()
    response.sweep(engine, LIVE, run)
    assert run.calls == []
    res = _history(api)["cmd-direct"]["result"]
    assert res["status"] == "denied" and "gateway address" in res["detail"]["reason"]


@requires_db
def test_stale_queued_commands_expire_and_never_run(api, engine) -> None:
    """Review on #39 (answer 4): gateway and endpoint commands both expire after the
    TTL, so a worker that was down never applies an old block."""
    endpoint_cmd = _post(api, load_fixture("response_command_example.json"))
    gateway_cmd = _post(api, _block())
    run = FakeRunner()
    with engine.begin() as conn:
        conn.execute(
            update(db.response_commands).values(
                created_utc=db.response_commands.c.created_utc - timedelta(seconds=301)
            )
        )
    assert response.sweep(engine, LIVE, run) == {"expired": 2}
    assert run.calls == []
    h = _history(api)
    for cid in (endpoint_cmd, gateway_cmd):
        assert h[cid]["command"]["status"] == "expired" and "result" not in h[cid]
    # Anas, review of #40: a delivered command never expires, so the agent's late
    # result is still accepted.
    delivered = _post(api, load_fixture("response_command_example.json"))
    with engine.begin() as conn:
        conn.execute(
            update(db.response_commands)
            .where(db.response_commands.c.command_id == delivered)
            .values(
                status="delivered",
                created_utc=db.response_commands.c.created_utc - timedelta(hours=1),
            )
        )
    assert response.sweep(engine, LIVE, run) == {}
    assert _history(api)[delivered]["command"]["status"] == "delivered"
    # A fresh endpoint command is left for the agent to poll.
    fresh = _post(api, load_fixture("response_command_example.json"))
    assert response.sweep(engine, LIVE, run) == {} and run.calls == []
    assert _history(api)[fresh]["command"]["status"] == "queued"


@requires_db
def test_expired_commands_do_not_change_the_block_cap(api, engine) -> None:
    """Follow-up from Anas's review of #39: an unblock that expires in the queue never
    ran, so its block still holds a slot; a block that expired never holds one."""

    def active() -> int:
        with engine.connect() as conn:
            return response.active_blocks(conn, datetime.now(UTC))

    def age(cid: str) -> None:
        rc = db.response_commands
        with engine.begin() as conn:
            conn.execute(
                update(rc)
                .where(rc.c.command_id == cid)
                .values(created_utc=rc.c.created_utc - timedelta(seconds=301))
            )

    block = _post(api, _block())
    response.sweep(engine, LIVE, FakeRunner())
    assert active() == 1
    un = _unblock(api, block)
    age(un)
    assert response.sweep(engine, LIVE, FakeRunner()) == {"expired": 1}
    assert _history(api)[un]["command"]["status"] == "expired"
    assert active() == 1  # the block is still in nft, so it still counts
    other = _block()
    other["params"]["dst_port"] = 9003
    stale = _post(api, other)
    assert active() == 2
    age(stale)
    response.sweep(engine, LIVE, FakeRunner())
    assert _history(api)[stale]["command"]["status"] == "expired"
    assert active() == 1  # never applied, so no slot


@requires_db
def test_reconcile_restores_active_blocks_only(api, engine) -> None:
    active = _post(api, _block())
    other = _block()
    other["params"]["dst_port"] = 9001
    unblocked = _post(api, other)
    dry = _post(api, _block(dry_run=True))
    response.sweep(engine, LIVE, FakeRunner())
    _unblock(api, unblocked)
    response.sweep(engine, LIVE, FakeRunner())
    expired = _block()
    expired["params"].update(dst_port=9002, timeout_seconds=60)
    old = _post(api, expired)
    response.sweep(engine, LIVE, FakeRunner())
    with engine.begin() as conn:
        conn.execute(
            update(db.response_results)
            .where(db.response_results.c.command_id == old)
            .values(
                executed_utc=db.response_results.c.executed_utc - timedelta(minutes=5)
            )
        )
        conn.execute(
            update(db.response_results)
            .where(db.response_results.c.command_id == active)
            .values(
                executed_utc=db.response_results.c.executed_utc - timedelta(seconds=100)
            )
        )
    run = FakeRunner()
    assert response.reconcile(engine, LIVE, run) == 1
    (argv,) = run.calls
    assert argv[:6] == NFT_ADD[:6]
    # remaining = 600 - ~100 s
    secs = int(argv[6].split("timeout ")[1].split("s")[0])
    assert 495 <= secs <= 501
    assert (
        dry and response.reconcile(engine, DRY, FakeRunner()) == 0
    )  # dry-run gateway: no-op


@requires_db
def test_run_loop_once(api, engine) -> None:
    cid = _post(api, _block())
    run = FakeRunner()
    url = engine.url.render_as_string(hide_password=False)
    # The test schema lives on the engine's search_path; the worker's engine is passed in.
    response.run(engine, url, LIVE, runner=run, max_loops=1)
    assert run.calls == [NFT_ADD]
    with engine.connect() as conn:
        assert (
            conn.execute(
                select(db.response_commands.c.status).where(
                    db.response_commands.c.command_id == cid
                )
            ).scalar_one()
            == "completed"
        )
