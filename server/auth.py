"""Browser session layer for the dashboard (roadmap R3c).

Endpoint agents and scripts keep the bearer tokens of contracts/openapi.yaml. A human
analyst logs in with a username and password and gets a server-side session: the browser
holds only a random token in the `__Host-nexus_session` cookie (Secure, HttpOnly,
SameSite=Strict); the database holds its sha256, the analyst, a CSRF token and the expiry
times. Nothing here is a contract object.

- Passwords: stdlib scrypt (n=2**17, r=8, p=1), parameters stored with each hash.
- Sessions: idle timeout and absolute lifetime (Settings), revoked on logout, on
  password change and when the analyst is disabled. A new session on every login.
- Lockout: MAX_FAILED_LOGINS consecutive failures lock the account for LOCKOUT_MINUTES.
- CSRF: cookie-authenticated requests that change state need the session's CSRF token in
  X-CSRF-Token and an allowed Origin (or Referer). Bearer requests are exempt: a browser
  never attaches an Authorization header on its own.

All functions take a SQLAlchemy connection and an explicit `now`, so tests can move time.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cache
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy import Connection, Engine, select

from server import db

COOKIE_NAME = "__Host-nexus_session"
CSRF_HEADER = "X-CSRF-Token"
ROLES = ("viewer", "responder")
USERNAME = re.compile(r"^[a-z0-9._-]{3,32}$")
# requested_by uses "user:dashboard-token" for the shared bearer token, so no analyst
# may take that name (audit identities must not collide).
RESERVED_USERNAMES = frozenset({"dashboard-token"})
MIN_PASSWORD_LEN = 12
MAX_PASSWORD_LEN = 1024
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
TOUCH_EVERY = timedelta(seconds=60)

SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_MAXMEM = 256 * 1024 * 1024
# Each scrypt call needs 128 MiB. Bound how many run at once so a burst of logins on the
# API thread pool cannot exhaust memory. Callers that wait just queue for a moment.
_SCRYPT_SLOTS = threading.BoundedSemaphore(2)


@dataclass(frozen=True)
class SessionInfo:
    analyst_id: int
    username: str
    role: str
    csrf_token: str
    expires_utc: datetime


# ---------- passwords ----------


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    with _SCRYPT_SLOTS:
        return hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=SCRYPT_MAXMEM,
            dklen=32,
        )


def hash_password(password: str) -> str:
    """Return 'scrypt$n=..,r=..,p=..$<salt_b64>$<hash_b64>'."""
    salt = secrets.token_bytes(16)
    key = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt$n={SCRYPT_N},r={SCRYPT_R},p={SCRYPT_P}${_b64(salt)}${_b64(key)}"


def verify_password(password: str, stored: str) -> bool:
    """Constant-time check. A malformed stored hash is simply a mismatch."""
    try:
        scheme, params, salt_b64, key_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        p = dict(kv.split("=", 1) for kv in params.split(","))
        n, r, par = int(p["n"]), int(p["r"]), int(p["p"])
        if not (2 <= n <= 2**20 and 1 <= r <= 32 and 1 <= par <= 16):
            return False  # out-of-range parameters: refuse, never 500 or hog memory
        salt = base64.b64decode(salt_b64, validate=True)
        expected = base64.b64decode(key_b64, validate=True)
        actual = _scrypt(password, salt, n, r, par)
    except (ValueError, KeyError, TypeError, OverflowError):
        return False
    return hmac.compare_digest(actual, expected)


def log_ref(username: str) -> str:
    """Short, stable reference for a submitted username in failure logs. The raw value
    is never logged: people sometimes type their password into the username field."""
    return hashlib.sha256(username.encode("utf-8")).hexdigest()[:12]


@cache
def _dummy_hash() -> str:
    return hash_password(secrets.token_urlsafe(16))


def check_new_password(password: str) -> None:
    if not MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN:
        raise ValueError(
            f"password must be {MIN_PASSWORD_LEN} to {MAX_PASSWORD_LEN} characters"
        )


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------- login and sessions ----------


def login(
    engine: Engine,
    username: str,
    password: str,
    now: datetime,
    lifetime: timedelta,
) -> tuple[str, SessionInfo] | None:
    """Check the password and open a new session. None on any failure.

    Three steps, so no database connection is held during the slow scrypt call:
    1. a short read of the analyst row (connection returned to the pool right away);
    2. scrypt verify with no connection held;
    3. a short transaction that locks the row (SELECT ... FOR UPDATE) and re-checks
       that the password hash is still the one verified and the analyst is still
       enabled and unlocked, then records the outcome. A password change or disable
       that lands during step 2 therefore makes the login fail.

    Every failure costs one scrypt call (a dummy one for unknown users) so the response
    time does not reveal whether a username exists, is disabled or is locked.
    """
    a = db.analysts
    name = username.strip().lower()
    with engine.connect() as conn:
        row = conn.execute(
            select(a.c.analyst_id, a.c.password_hash).where(a.c.username == name)
        ).one_or_none()
    if row is None or len(password) > MAX_PASSWORD_LEN:
        verify_password(password[:MAX_PASSWORD_LEN], _dummy_hash())
        return None
    ok = verify_password(password, row.password_hash)

    with engine.begin() as conn:
        cur = conn.execute(
            select(a).where(a.c.analyst_id == row.analyst_id).with_for_update()
        ).one_or_none()
        if cur is None or cur.password_hash != row.password_hash:
            return None  # deleted or password changed while we were verifying
        locked = cur.locked_until_utc is not None and cur.locked_until_utc > now
        if cur.disabled or locked:
            return None
        if not ok:
            # The row lock serialises parallel wrong guesses, so each one counts.
            failures = cur.failed_logins + 1
            values: dict[str, Any] = {"failed_logins": failures}
            if failures >= MAX_FAILED_LOGINS:
                values = {
                    "failed_logins": 0,
                    "locked_until_utc": now + timedelta(minutes=LOCKOUT_MINUTES),
                }
            conn.execute(
                a.update().where(a.c.analyst_id == cur.analyst_id).values(values)
            )
            return None
        conn.execute(
            a.update()
            .where(a.c.analyst_id == cur.analyst_id)
            .values(failed_logins=0, locked_until_utc=None)
        )
        token = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        expires = now + lifetime
        conn.execute(
            db.analyst_sessions.insert().values(
                session_hash=token_hash(token),
                analyst_id=cur.analyst_id,
                csrf_token=csrf,
                created_utc=now,
                last_seen_utc=now,
                expires_utc=expires,
            )
        )
    return token, SessionInfo(cur.analyst_id, cur.username, cur.role, csrf, expires)


def lookup_session(
    conn: Connection,
    token: str,
    now: datetime,
    idle: timedelta,
    *,
    touch: bool = True,
) -> SessionInfo | None:
    """Valid session for this cookie value, or None. Refreshes last_seen_utc at most
    once per TOUCH_EVERY so a page full of requests is not a page full of writes.
    touch=False only checks: an open SSE stream re-checks its session without keeping
    it alive, so the idle timeout still ends it."""
    s, a = db.analyst_sessions, db.analysts
    row = conn.execute(
        select(
            s.c.session_hash,
            s.c.csrf_token,
            s.c.last_seen_utc,
            s.c.expires_utc,
            s.c.revoked_utc,
            a.c.analyst_id,
            a.c.username,
            a.c.role,
            a.c.disabled,
        )
        .join(a, a.c.analyst_id == s.c.analyst_id)
        .where(s.c.session_hash == token_hash(token))
    ).one_or_none()
    if (
        row is None
        or row.revoked_utc is not None
        or row.disabled
        or now >= row.expires_utc
        or now - row.last_seen_utc >= idle
    ):
        return None
    if touch and now - row.last_seen_utc >= TOUCH_EVERY:
        conn.execute(
            s.update()
            .where(s.c.session_hash == row.session_hash)
            .values(last_seen_utc=now)
        )
    return SessionInfo(
        row.analyst_id, row.username, row.role, row.csrf_token, row.expires_utc
    )


def revoke_session(conn: Connection, token: str, now: datetime) -> None:
    s = db.analyst_sessions
    conn.execute(
        s.update()
        .where(s.c.session_hash == token_hash(token), s.c.revoked_utc.is_(None))
        .values(revoked_utc=now)
    )


def revoke_all(conn: Connection, analyst_id: int, now: datetime) -> int:
    s = db.analyst_sessions
    result = conn.execute(
        s.update()
        .where(s.c.analyst_id == analyst_id, s.c.revoked_utc.is_(None))
        .values(revoked_utc=now)
    )
    return result.rowcount


# ---------- CSRF and Origin ----------


def request_origin(origin: str | None, referer: str | None) -> str | None:
    """The Origin header, else scheme://host[:port] of the Referer, else None."""
    if origin and origin != "null":
        return origin.rstrip("/")
    if referer:
        parts = urlsplit(referer)
        if parts.scheme and parts.netloc:
            return f"{parts.scheme}://{parts.netloc}"
    return None


def origin_allowed(
    origin: str | None, referer: str | None, allowed: tuple[str, ...]
) -> bool:
    """Fail closed: no allowed origins configured means no cookie writes."""
    value = request_origin(origin, referer)
    return value is not None and value in allowed


def csrf_ok(expected: str, sent: str | None) -> bool:
    return bool(sent) and hmac.compare_digest(
        expected.encode("utf-8"), sent.encode("utf-8")
    )
