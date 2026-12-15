"""Admin commands.

    python -m server.manage init-db
    python -m server.manage gen-token <endpoint_id> --os linux|windows
    python -m server.manage create-analyst <username> --role viewer|responder
    python -m server.manage set-password <username>
    python -m server.manage disable-analyst <username>
    python -m server.manage revoke-sessions <username>
    python -m server.manage ti-import <source> <file>
    python -m server.manage ti-refresh [--source <source>]
    python -m server.manage ti-status
    python -m server.manage ti-check [--online]
    python -m server.manage check-response

gen-token prints the new token once on stdout (put it in the agent's .env as NEXUS_TOKEN)
and stores only its sha256 in endpoints.token_hash. Running it again replaces the token.

Analyst commands (R3c, dashboard login) read the password with getpass (asked twice), or
one line from stdin with --password-stdin. set-password and disable-analyst revoke every
live session of that analyst; revoke-sessions only logs them out everywhere.

TI commands (R7, server/ti.py): ti-import loads a feed file you copied by hand (isolated
lab; .csv, .txt or the .zip export); ti-refresh downloads feeds now instead of waiting
for nexus-ti's timer; ti-status prints feed health, VirusTotal budget and the hash list.

check-response (R8 deploy check): runs
SELECT analyst_id, username FROM analysts WHERE username='dashboard-token'
and exits 1 if it returns a row (nexus-api then answers 503 on POST /response/commands).
It also prints the response policy the gateway will apply.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import re
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import Connection, Engine, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from server import auth, db, response, ti
from server.api import hash_token
from server.config import setup_logging

log = logging.getLogger("nexus.manage")
ENDPOINT_ID = re.compile(r"^[a-z0-9-]+$")


def init_db() -> None:
    db.create_all(db.get_engine())
    log.info("database schema created (idempotent)")


def gen_token(endpoint_id: str, os_name: str) -> str:
    if not ENDPOINT_ID.fullmatch(endpoint_id):
        raise SystemExit(f"endpoint_id must be a lowercase slug, got {endpoint_id!r}")
    token = secrets.token_urlsafe(32)
    stmt = pg_insert(db.endpoints).values(
        endpoint_id=endpoint_id, os=os_name, token_hash=hash_token(token)
    )
    stmt = stmt.on_conflict_do_update(
        index_elements=[db.endpoints.c.endpoint_id],
        set_={"token_hash": stmt.excluded.token_hash, "os": stmt.excluded.os},
    )
    with db.get_engine().begin() as conn:
        conn.execute(stmt)
    log.info("endpoint token set", extra={"fields": {"endpoint_id": endpoint_id}})
    return token


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("New password: ")
        if getpass.getpass("Repeat password: ") != password:
            raise SystemExit("passwords do not match")
    try:
        auth.check_new_password(password)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc
    return password


def _analyst_id(conn: Connection, username: str) -> int:
    analyst_id = conn.execute(
        select(db.analysts.c.analyst_id).where(db.analysts.c.username == username)
    ).scalar_one_or_none()
    if analyst_id is None:
        raise SystemExit(f"no analyst named {username!r}")
    return analyst_id


def create_analyst(
    username: str, role: str, password: str, engine: Engine | None = None
) -> None:
    if not auth.USERNAME.fullmatch(username) or username in auth.RESERVED_USERNAMES:
        raise SystemExit(
            f"username must match {auth.USERNAME.pattern} and not be reserved "
            f"({', '.join(sorted(auth.RESERVED_USERNAMES))}), got {username!r}"
        )
    now = datetime.now(timezone.utc)
    with (engine or db.get_engine()).begin() as conn:
        exists = conn.execute(
            select(db.analysts.c.analyst_id).where(db.analysts.c.username == username)
        ).first()
        if exists:
            raise SystemExit(f"analyst {username!r} already exists (use set-password)")
        conn.execute(
            db.analysts.insert().values(
                username=username,
                password_hash=auth.hash_password(password),
                role=role,
                created_utc=now,
                password_changed_utc=now,
            )
        )
    log.info("analyst created", extra={"fields": {"analyst": username, "role": role}})


def set_password(username: str, password: str, engine: Engine | None = None) -> None:
    now = datetime.now(timezone.utc)
    hashed = auth.hash_password(password)
    with (engine or db.get_engine()).begin() as conn:
        analyst_id = _analyst_id(conn, username)
        conn.execute(
            db.analysts.update()
            .where(db.analysts.c.analyst_id == analyst_id)
            .values(
                password_hash=hashed,
                password_changed_utc=now,
                failed_logins=0,
                locked_until_utc=None,
            )
        )
        revoked = auth.revoke_all(conn, analyst_id, now)
    log.info(
        "password changed",
        extra={"fields": {"analyst": username, "sessions_revoked": revoked}},
    )


def disable_analyst(username: str, engine: Engine | None = None) -> None:
    now = datetime.now(timezone.utc)
    with (engine or db.get_engine()).begin() as conn:
        analyst_id = _analyst_id(conn, username)
        conn.execute(
            db.analysts.update()
            .where(db.analysts.c.analyst_id == analyst_id)
            .values(disabled=True)
        )
        revoked = auth.revoke_all(conn, analyst_id, now)
    log.info(
        "analyst disabled",
        extra={"fields": {"analyst": username, "sessions_revoked": revoked}},
    )


def revoke_sessions(username: str, engine: Engine | None = None) -> None:
    with (engine or db.get_engine()).begin() as conn:
        revoked = auth.revoke_all(
            conn, _analyst_id(conn, username), datetime.now(timezone.utc)
        )
    log.info(
        "sessions revoked",
        extra={"fields": {"analyst": username, "sessions_revoked": revoked}},
    )


TI_SOURCES = [
    ti.SOURCE_LAB,
    ti.SOURCE_MALWAREBAZAAR,
    ti.SOURCE_FEODO,
    ti.SOURCE_URLHAUS,
]


def ti_import(source: str, path: str, engine: Engine | None = None) -> ti.LoadResult:
    engine = engine or db.get_engine()
    ti.check_schema(engine)
    return ti.import_file(engine, source, Path(path), ti.TiConfig.from_env())


def ti_refresh(source: str | None, engine: Engine | None = None) -> int:
    """Download now. Returns the number of feeds that failed."""
    engine = engine or db.get_engine()
    ti.check_schema(engine)
    cfg = ti.TiConfig.from_env()
    failed = 0
    for feed in cfg.feeds():
        if source and feed.source != source:
            continue
        res = ti.refresh_feed(engine, feed, cfg)
        if res is None:
            sys.stdout.write(f"{feed.source}: skipped (NEXUS_ABUSECH_AUTH_KEY unset)\n")
        elif res.error:
            failed += 1
            sys.stdout.write(f"{feed.source}: FAILED {res.error}\n")
        else:
            sys.stdout.write(
                f"{feed.source}: {res.rows} rows loaded, {res.total} kept\n"
            )
    return failed


def ti_status(engine: Engine | None = None) -> str:
    engine = engine or db.get_engine()
    ti.check_schema(engine)
    return ti.format_status(ti.status(engine, ti.TiConfig.from_env()))


def ti_check(online: bool, engine: Engine | None = None) -> tuple[str, bool]:
    """Preflight report and whether nothing failed (warnings are fine)."""
    checks = ti.preflight(
        engine or db.get_engine(), ti.TiConfig.from_env(), online=online
    )
    return ti.format_checks(checks), all(c.ok is not False for c in checks)


def check_response(engine: Engine | None = None) -> tuple[bool, str]:
    """(ok, report) for the R8 deploy check."""
    engine = engine or db.get_engine()
    with engine.connect() as conn:
        rows = response.dashboard_token_accounts(conn)
    cfg = response.ResponseSettings.from_env()
    lines = [
        f"dashboard-token analyst rows: {len(rows)}"
        + "".join(f"\n  analyst_id={aid} username={name}" for aid, name in rows),
        f"forced dry-run: {cfg.force_dry_run}",
        "allowed cidrs: " + ",".join(str(n) for n in cfg.allowed_cidrs),
        "protected cidrs: " + ",".join(str(n) for n in cfg.protected_cidrs),
        "gateway ips: " + ",".join(sorted(cfg.gateway_ips)),
        f"default timeout: {cfg.default_timeout_s}s, max active blocks: "
        f"{cfg.max_active_blocks}, rate: {cfg.rate_per_minute}/min per requester",
        (
            "OK"
            if not rows
            else "FAIL: rename or delete that analyst before using response"
        ),
    ]
    return not rows, "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    setup_logging()
    p = argparse.ArgumentParser(prog="python -m server.manage")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db", help="create tables and indexes")
    g = sub.add_parser("gen-token", help="create or replace an endpoint token")
    g.add_argument("endpoint_id")
    g.add_argument("--os", dest="os_name", choices=["linux", "windows"], required=True)
    c = sub.add_parser("create-analyst", help="create a dashboard login")
    c.add_argument("username")
    c.add_argument("--role", choices=list(auth.ROLES), required=True)
    c.add_argument("--password-stdin", action="store_true")
    sp = sub.add_parser("set-password", help="change a password, revoke its sessions")
    sp.add_argument("username")
    sp.add_argument("--password-stdin", action="store_true")
    d = sub.add_parser("disable-analyst", help="block a login, revoke its sessions")
    d.add_argument("username")
    r = sub.add_parser("revoke-sessions", help="log an analyst out everywhere")
    r.add_argument("username")
    ti_imp = sub.add_parser("ti-import", help="load a TI feed file into ti_indicators")
    ti_imp.add_argument("source", choices=TI_SOURCES)
    ti_imp.add_argument("file")
    ti_ref = sub.add_parser("ti-refresh", help="download TI feeds now")
    ti_ref.add_argument("--source", choices=TI_SOURCES[1:])
    sub.add_parser("ti-status", help="TI feed health, VirusTotal budget, hash list")
    tc = sub.add_parser("ti-check", help="preflight: DB, lab file, keys, feeds")
    tc.add_argument(
        "--online",
        action="store_true",
        help="also fetch each feed and look up EICAR on VirusTotal (1 request)",
    )
    sub.add_parser("check-response", help="R8 deploy check and response policy")
    args = p.parse_args(argv)
    if args.cmd == "init-db":
        init_db()
    elif args.cmd == "gen-token":
        sys.stdout.write(gen_token(args.endpoint_id, args.os_name) + "\n")
    elif args.cmd == "create-analyst":
        create_analyst(args.username, args.role, _read_password(args.password_stdin))
    elif args.cmd == "set-password":
        set_password(args.username, _read_password(args.password_stdin))
    elif args.cmd == "disable-analyst":
        disable_analyst(args.username)
    elif args.cmd == "ti-import":
        res = ti_import(args.source, args.file)
        sys.stdout.write(f"{res.source}: {res.rows} rows loaded, {res.total} kept\n")
    elif args.cmd == "ti-refresh":
        sys.exit(1 if ti_refresh(args.source) else 0)
    elif args.cmd == "ti-status":
        sys.stdout.write(ti_status() + "\n")
    elif args.cmd == "ti-check":
        report, ok = ti_check(args.online)
        sys.stdout.write(report + "\n")
        sys.exit(0 if ok else 1)
    elif args.cmd == "check-response":
        ok, report = check_response()
        sys.stdout.write(report + "\n")
        sys.exit(0 if ok else 1)
    else:
        revoke_sessions(args.username)


if __name__ == "__main__":
    main()
