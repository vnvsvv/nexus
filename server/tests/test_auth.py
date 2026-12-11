"""Tests for the browser session layer (R3c): server/auth.py, /auth/*, cookie auth on
/api/v1, CSRF + Origin, roles, security headers, admin commands."""

from __future__ import annotations

import io
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest
from conftest import load_fixture, requires_db
from fastapi.testclient import TestClient
from sqlalchemy import select

from server import auth, db, manage
from server.api import Auth, create_app, hash_token, requested_by, require_responder
from server.config import Settings

ORIGIN = "https://nexus-server:8443"
DASH = "dashtoken"
LIN_TOKEN = "linux-token"
INC = "/api/v1/incidents"
PW = "correct horse battery"
TEST_ROUTE = "/api/v1/_test/responder"


@pytest.fixture(autouse=True)
def fast_scrypt(monkeypatch: pytest.MonkeyPatch) -> None:
    """Production n=2**17 takes ~0.3 s per hash; tests use a small n."""
    monkeypatch.setattr(auth, "SCRYPT_N", 2**10)
    auth._dummy_hash.cache_clear()


def _settings(**kw: Any) -> Settings:
    base: dict[str, Any] = {
        "db_url": "unused",
        "dashboard_token": DASH,
        "allowed_origins": (ORIGIN,),
    }
    base.update(kw)
    return Settings(**base)


def _app(engine, **kw: Any):
    app = create_app(engine, _settings(**kw))

    # Test-only route standing in for the future pin / response routes (R5/R8).
    @app.post(TEST_ROUTE)
    def _responder_only(principal: Auth) -> dict[str, str]:
        require_responder(principal)
        return {"requested_by": requested_by(principal)}

    return app


def _client(engine, **kw: Any) -> TestClient:
    # https base URL so the client keeps the Secure cookie.
    return TestClient(_app(engine, **kw), base_url="https://testserver")


def _add(engine, username: str, role: str = "viewer", **cols: Any) -> int:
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
                **cols,
            )
            .returning(db.analysts.c.analyst_id)
        ).scalar_one()


def _login(c: TestClient, username: str, password: str = PW, origin: str = ORIGIN):
    return c.post(
        "/auth/login",
        json={"username": username, "password": password},
        headers={"Origin": origin},
    )


def _write_headers(c: TestClient) -> dict[str, str]:
    csrf = c.get("/auth/session").json()["csrf_token"]
    return {"X-CSRF-Token": csrf, "Origin": ORIGIN}


@pytest.fixture()
def client(engine) -> TestClient:
    with engine.begin() as conn:
        conn.execute(
            db.endpoints.insert().values(
                endpoint_id="linux-vm-01", os="linux", token_hash=hash_token(LIN_TOKEN)
            )
        )
    _add(engine, "alice", "viewer")
    _add(engine, "bob", "responder")
    return _client(engine)


def _sessions(engine) -> list[Any]:
    with engine.connect() as conn:
        return conn.execute(select(db.analyst_sessions)).all()


# ---------- no database ----------


def test_hash_and_verify_roundtrip() -> None:
    stored = auth.hash_password(PW)
    assert stored.startswith("scrypt$n=1024,r=8,p=1$")
    assert auth.verify_password(PW, stored)
    assert not auth.verify_password(PW + "x", stored)
    assert auth.hash_password(PW) != stored  # random salt


def test_production_scrypt_parameters(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.undo()
    assert (auth.SCRYPT_N, auth.SCRYPT_R, auth.SCRYPT_P) == (2**17, 8, 1)


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "plain",
        "bcrypt$x$y$z",
        "scrypt$n=1024,r=8$AAAA$AAAA",
        "scrypt$n=1024,r=8,p=1$!!!$AAAA",
        "scrypt$n=1000,r=8,p=1$AAAAAAAAAAAAAAAAAAAAAA==$AAAA",
    ],
)
def test_malformed_hash_is_a_mismatch(stored: str) -> None:
    assert auth.verify_password(PW, stored) is False


def test_new_password_length() -> None:
    with pytest.raises(ValueError):
        auth.check_new_password("short")
    auth.check_new_password("x" * auth.MIN_PASSWORD_LEN)


@pytest.mark.parametrize(
    "origin,referer,ok",
    [
        (ORIGIN, None, True),
        (ORIGIN + "/", None, True),
        ("https://evil.example", None, False),
        (None, ORIGIN + "/ui/incidents/1", True),
        (None, "https://evil.example/x", False),
        ("null", None, False),
        (None, None, False),
    ],
)
def test_origin_allowed(origin, referer, ok) -> None:
    assert auth.origin_allowed(origin, referer, (ORIGIN,)) is ok


def test_no_allowed_origins_fails_closed() -> None:
    assert not auth.origin_allowed(ORIGIN, None, ())


def test_csrf_ok() -> None:
    assert auth.csrf_ok("abc", "abc")
    assert not auth.csrf_ok("abc", "abd")
    assert not auth.csrf_ok("abc", None)
    assert not auth.csrf_ok("abc", "")


# ---------- login / session ----------


@requires_db
def test_login_sets_hardened_cookie_and_session(client, engine) -> None:
    r = _login(client, "alice")
    assert r.status_code == 200
    body = r.json()
    assert body["username"] == "alice" and body["role"] == "viewer"
    assert body["expires_utc"].endswith("Z") and len(body["csrf_token"]) >= 32
    cookie = r.headers["set-cookie"]
    assert cookie.startswith(f"{auth.COOKIE_NAME}=")
    for attr in ("HttpOnly", "Max-Age=28800", "Path=/", "SameSite=strict", "Secure"):
        assert attr in cookie, attr
    assert "Domain" not in cookie
    me = client.get("/auth/session")
    assert me.status_code == 200 and me.json() == body
    # Only the hash is stored.
    token = client.cookies[auth.COOKIE_NAME]
    (row,) = _sessions(engine)
    assert row.session_hash == auth.token_hash(token) != token


@requires_db
def test_login_failures_look_identical(client, engine) -> None:
    _add(engine, "carol", disabled=True)
    responses = [
        _login(client, "alice", "wrong password!"),
        _login(client, "nobody"),
        _login(client, "carol"),
    ]
    assert {r.status_code for r in responses} == {401}
    assert {r.text for r in responses} == {'{"error":"invalid credentials"}'}
    assert all("set-cookie" not in r.headers for r in responses)
    assert _sessions(engine) == []


@requires_db
def test_login_needs_allowed_origin(client) -> None:
    assert _login(client, "alice", origin="https://evil.example").status_code == 403
    r = client.post("/auth/login", json={"username": "alice", "password": PW})
    assert r.status_code == 403


@requires_db
def test_login_bad_body(client) -> None:
    r = client.post(
        "/auth/login", json={"username": "alice"}, headers={"Origin": ORIGIN}
    )
    assert r.status_code == 400


@requires_db
def test_lockout_after_five_failures(client, engine) -> None:
    for _ in range(auth.MAX_FAILED_LOGINS):
        assert _login(client, "alice", "wrong password!").status_code == 401
    assert _login(client, "alice").status_code == 401  # right password, locked
    with engine.begin() as conn:
        conn.execute(
            db.analysts.update()
            .where(db.analysts.c.username == "alice")
            .values(locked_until_utc=datetime.now(timezone.utc) - timedelta(seconds=1))
        )
    assert _login(client, "alice").status_code == 200
    with engine.connect() as conn:
        failed = conn.execute(
            select(db.analysts.c.failed_logins).where(db.analysts.c.username == "alice")
        ).scalar_one()
    assert failed == 0


@requires_db
def test_every_login_is_a_new_session(client, engine) -> None:
    _login(client, "alice")
    first = client.cookies[auth.COOKIE_NAME]
    client.cookies.clear()
    _login(client, "alice")
    assert client.cookies[auth.COOKIE_NAME] != first
    assert len(_sessions(engine)) == 2


# ---------- cookie on /api/v1 ----------


@requires_db
def test_session_reads_incidents(client) -> None:
    inc = load_fixture("incident_linux_l1.json")
    assert (
        client.post(
            INC, json=inc, headers={"Authorization": f"Bearer {LIN_TOKEN}"}
        ).status_code
        == 200
    )
    _login(client, "alice")
    lst = client.get(INC)
    assert lst.status_code == 200 and lst.json()["total"] == 1
    one = client.get(f"{INC}/{inc['incident_id']}")
    assert one.status_code == 200 and one.json()["incident"]["incident_id"] == (
        inc["incident_id"]
    )


@requires_db
def test_bad_sessions_are_401(client, engine) -> None:
    assert client.get(INC).status_code == 401
    client.cookies.set(auth.COOKIE_NAME, "garbage")
    assert client.get(INC).status_code == 401
    client.cookies.clear()

    now = datetime.now(timezone.utc)
    cases = {
        "revoked_utc": now,
        "last_seen_utc": now - timedelta(minutes=31),  # idle 30 min
        "expires_utc": now - timedelta(seconds=1),  # absolute
    }
    for column, value in cases.items():
        _login(client, "alice")
        token = client.cookies[auth.COOKIE_NAME]
        assert client.get(INC).status_code == 200
        with engine.begin() as conn:
            conn.execute(
                db.analyst_sessions.update()
                .where(db.analyst_sessions.c.session_hash == auth.token_hash(token))
                .values({column: value})
            )
        r = client.get(INC)
        assert r.status_code == 401, column
        assert r.json() == {"error": "missing or invalid token"}
        client.cookies.clear()


@requires_db
def test_last_seen_touched_at_most_once_a_minute(client, engine) -> None:
    _login(client, "alice")
    (before,) = _sessions(engine)
    client.get(INC)
    (same,) = _sessions(engine)
    assert same.last_seen_utc == before.last_seen_utc
    old = datetime.now(timezone.utc) - timedelta(minutes=2)
    with engine.begin() as conn:
        conn.execute(db.analyst_sessions.update().values(last_seen_utc=old))
    client.get(INC)
    (after,) = _sessions(engine)
    assert after.last_seen_utc > old + timedelta(minutes=1)


@requires_db
def test_session_cannot_call_agent_routes(client) -> None:
    _login(client, "bob")
    h = _write_headers(client)
    inc = load_fixture("incident_linux_l1.json")
    assert client.post(INC, json=inc, headers=h).status_code == 401
    hb = load_fixture("heartbeat_example.json")
    url = f"/api/v1/endpoints/{hb['endpoint_id']}/heartbeat"
    assert client.post(url, json=hb, headers=h).status_code == 401


@requires_db
def test_bearer_wins_over_cookie(client) -> None:
    _login(client, "alice")
    r = client.get(INC, headers={"Authorization": "Bearer wrong"})
    assert r.status_code == 401  # no fallback to the valid cookie


# ---------- CSRF + Origin on cookie writes ----------


@requires_db
def test_csrf_and_origin_required_for_cookie_writes(client) -> None:
    _login(client, "bob")
    csrf = client.get("/auth/session").json()["csrf_token"]
    cases = [
        ({}, 403),
        ({"X-CSRF-Token": "wrong", "Origin": ORIGIN}, 403),
        ({"X-CSRF-Token": csrf, "Origin": "https://evil.example"}, 403),
        ({"X-CSRF-Token": csrf}, 403),  # neither Origin nor Referer
        ({"X-CSRF-Token": csrf, "Referer": ORIGIN + "/ui/"}, 200),
        ({"X-CSRF-Token": csrf, "Origin": ORIGIN}, 200),
    ]
    for headers, status in cases:
        r = client.post(TEST_ROUTE, headers=headers)
        assert r.status_code == status, headers
        if status == 403:
            assert r.json() == {"error": "csrf check failed"}


@requires_db
def test_bearer_writes_need_no_csrf(client) -> None:
    r = client.post(TEST_ROUTE, headers={"Authorization": f"Bearer {DASH}"})
    assert r.status_code == 200
    assert r.json() == {"requested_by": "user:dashboard-token"}


# ---------- roles ----------


@requires_db
def test_roles(client) -> None:
    _login(client, "alice")
    r = client.post(TEST_ROUTE, headers=_write_headers(client))
    assert r.status_code == 403 and r.json() == {"error": "forbidden"}
    client.cookies.clear()
    _login(client, "bob")
    r = client.post(TEST_ROUTE, headers=_write_headers(client))
    assert r.status_code == 200 and r.json() == {"requested_by": "user:bob"}


@requires_db
def test_endpoint_token_still_gets_401_on_reader_routes(client) -> None:
    r = client.get(INC, headers={"Authorization": f"Bearer {LIN_TOKEN}"})
    assert r.status_code == 401 and r.json() == {"error": "dashboard token required"}


# ---------- logout ----------


@requires_db
def test_logout(client) -> None:
    _login(client, "alice")
    token = client.cookies[auth.COOKIE_NAME]
    assert client.post("/auth/logout").status_code == 403  # no CSRF token
    r = client.post("/auth/logout", headers=_write_headers(client))
    assert r.status_code == 204
    cleared = r.headers["set-cookie"]
    assert cleared.startswith(f'{auth.COOKIE_NAME}=""') and "Max-Age=0" in cleared
    client.cookies.set(auth.COOKIE_NAME, token)  # replay the old cookie
    assert client.get(INC).status_code == 401
    assert client.get("/auth/session").status_code == 401


@requires_db
def test_session_endpoint_rejects_bearer(client) -> None:
    r = client.get("/auth/session", headers={"Authorization": f"Bearer {DASH}"})
    assert r.status_code == 401


# ---------- headers ----------


@requires_db
def test_security_headers(client) -> None:
    for path in (INC, "/auth/session"):
        r = client.get(path)
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["x-frame-options"] == "DENY"
        assert r.headers["referrer-policy"] == "no-referrer"
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert "strict-transport-security" not in r.headers


@requires_db
def test_hsts_only_with_tls(engine) -> None:
    c = _client(engine, tls_enabled=True)
    assert c.get(INC).headers["strict-transport-security"] == "max-age=31536000"


# ---------- /ui static files ----------


def test_ui_not_mounted_without_dist(tmp_path) -> None:
    c = TestClient(create_app(object(), _settings(dashboard_dist=None)))
    assert c.get("/ui/").status_code == 404


def test_ui_serves_files_with_history_fallback(tmp_path) -> None:
    (tmp_path / "index.html").write_text("<html>spa</html>")
    (tmp_path / "assets").mkdir()
    (tmp_path / "assets" / "app.js").write_text("console.log(1)")
    (tmp_path.parent / "secret.txt").write_text("nope")
    c = TestClient(create_app(object(), _settings(dashboard_dist=str(tmp_path))))
    assert c.get("/ui", follow_redirects=False).status_code == 308
    assert c.get("/ui/").text == "<html>spa</html>"
    assert c.get("/ui/assets/app.js").text == "console.log(1)"
    assert c.get("/ui/incidents/linux-vm-01:abc").text == "<html>spa</html>"
    assert c.get("/ui/assets/missing.js").status_code == 404
    assert c.get("/ui/..%2Fsecret.txt").status_code == 404
    assert "content-security-policy" in c.get("/ui/").headers


# ---------- admin commands ----------


@requires_db
def test_manage_create_login_disable(engine, monkeypatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO(PW + "\n"))
    manage.create_analyst("dana", "responder", manage._read_password(True), engine)
    with pytest.raises(SystemExit):
        manage.create_analyst("dana", "viewer", PW, engine)
    with pytest.raises(SystemExit):
        manage.create_analyst("Bad Name", "viewer", PW, engine)
    c = _client(engine)
    assert _login(c, "dana").status_code == 200
    assert c.get(INC).status_code == 200
    manage.disable_analyst("dana", engine)
    assert c.get(INC).status_code == 401
    assert _login(c, "dana").status_code == 401


@requires_db
def test_manage_set_password_and_revoke(engine) -> None:
    _add(engine, "erin")
    c = _client(engine)
    _login(c, "erin")
    manage.set_password("erin", "a brand new password", engine)
    assert c.get(INC).status_code == 401
    assert _login(c, "erin").status_code == 401
    assert _login(c, "erin", "a brand new password").status_code == 200
    manage.revoke_sessions("erin", engine)
    assert c.get(INC).status_code == 401
    with pytest.raises(SystemExit):
        manage.revoke_sessions("nobody", engine)


def test_read_password_rejects_short(monkeypatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("short\n"))
    with pytest.raises(SystemExit):
        manage._read_password(True)


# ---------- login concurrency (Anas's review: no connection held during scrypt,
# re-check before creating the session) ----------


def _during_verify(monkeypatch: pytest.MonkeyPatch, action) -> list[int]:
    """Run `action` inside the real (non-dummy) password check of the next login."""
    real = auth.verify_password
    seen: list[int] = []

    def spy(password: str, stored: str) -> bool:
        result = real(password, stored)
        if stored != auth._dummy_hash():
            seen.append(1)
            action()
        return result

    monkeypatch.setattr(auth, "verify_password", spy)
    return seen


@requires_db
def test_no_connection_held_during_password_check(client, engine, monkeypatch) -> None:
    checked_out: list[int] = []
    seen = _during_verify(
        monkeypatch, lambda: checked_out.append(engine.pool.checkedout())
    )
    assert _login(client, "alice").status_code == 200
    assert seen and checked_out == [0]


@requires_db
def test_password_changed_during_login_gives_no_session(
    client, engine, monkeypatch
) -> None:
    _during_verify(
        monkeypatch,
        lambda: manage.set_password("alice", "a brand new password", engine),
    )
    r = _login(client, "alice")  # old password, verified just before the change
    assert r.status_code == 401 and r.json() == {"error": "invalid credentials"}
    assert "set-cookie" not in r.headers
    assert _sessions(engine) == []


@requires_db
def test_disabled_during_login_gives_no_session(client, engine, monkeypatch) -> None:
    _during_verify(monkeypatch, lambda: manage.disable_analyst("alice", engine))
    assert _login(client, "alice").status_code == 401
    assert _sessions(engine) == []


@requires_db
def test_wrong_guesses_still_counted_after_split(client, engine) -> None:
    for i in range(auth.MAX_FAILED_LOGINS - 1):
        _login(client, "alice", "wrong password!")
        with engine.connect() as conn:
            failed = conn.execute(
                select(db.analysts.c.failed_logins).where(
                    db.analysts.c.username == "alice"
                )
            ).scalar_one()
        assert failed == i + 1
    _login(client, "alice", "wrong password!")
    assert _login(client, "alice").status_code == 401  # locked


# ---------- follow-ups from Anas's #21 review (non-blocking notes 1, 2, 3, 5) ----------


@pytest.mark.parametrize(
    "params",
    [
        "n=3,r=8,p=1",
        "n=1048577,r=8,p=1",
        "n=1024,r=0,p=1",
        "n=1024,r=8,p=99",
        "n=2,r=99999999999999999999,p=1",
    ],
)
def test_out_of_range_scrypt_params_are_a_mismatch(params: str) -> None:
    stored = f"scrypt${params}$AAAAAAAAAAAAAAAAAAAAAA==$AAAA"
    assert auth.verify_password(PW, stored) is False


def test_log_ref_hides_the_raw_username() -> None:
    ref = auth.log_ref("my secret password")
    assert len(ref) == 12 and "secret" not in ref
    assert ref == auth.log_ref("my secret password")


@requires_db
def test_failed_login_log_has_no_raw_username(client, caplog) -> None:
    caplog.set_level("WARNING", logger="nexus.api")
    _login(client, "typed-my-password-here", "x" * 12)
    text = " ".join(
        str(getattr(r, "fields", "")) + r.getMessage() for r in caplog.records
    )
    assert "login failed" in text and "typed-my-password-here" not in text


@requires_db
def test_dashboard_token_username_is_reserved(engine) -> None:
    with pytest.raises(SystemExit):
        manage.create_analyst("dashboard-token", "responder", PW, engine)


def test_env_example_leaves_dashboard_token_unset() -> None:
    from conftest import ROOT

    lines = (ROOT / "server" / ".env.example").read_text().splitlines()
    assert "NEXUS_DASHBOARD_TOKEN=" in lines
