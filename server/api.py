"""FastAPI app implementing contracts/openapi.yaml (process: nexus-api).

Roadmap: R3. Implemented so far (R3a): bearer auth, POST /incidents (upsert),
POST /endpoints/{endpoint_id}/heartbeat, GET /incidents/{incident_id}
(ServerIncidentView assembled from the tables), GET /incidents (IncidentSummary list).
R3c: browser sessions for the dashboard (server/auth.py): /auth/login, /auth/logout,
/auth/session, cookie authentication on /api/v1 as an alternative to the dashboard
bearer token, CSRF + Origin checks, roles, security headers, optional /ui static files.
R6 V5c: GET /network/alerts, GET /network/flows/{flow_id}, GET /stream (SSE:
incident.created, incident.updated, network_alert.created).
R7: GET /ti/hashes (hash list for NX-ANY-001, ETag/If-None-Match), the real
ti_hashes_version in the heartbeat answer, and server.enrichment in the incident view
(rows written by nexus-ti, server/ti.py).
R8b: agent command queue: GET /endpoints/{id}/commands (queued -> delivered, oldest
first, commands older than NEXUS_COMMAND_TTL_SECONDS are not delivered) and
POST /commands/{id}/result (the command's own endpoint only; first result wins).
R8a: POST /response/commands (responder; server sets requested_by, created_utc,
command_id, status and the analyst_id audit column; policy in server/response.py) and
GET /response/commands (history).
Pin: POST /incidents/{id}/correlations/{connection_id}/pin (responder; only a stored
candidate of an ambiguous correlation of the current version; links the connection's
network alerts and sends incident.updated).
TODO (R3b): /endpoints, /network/connections, /stats,
/export/correlations, /health; SSE endpoint.heartbeat and response.updated (R8).

Boundaries (see server/README.md, "Processes"):
- Runs with NO Linux capabilities. It never calls nft, conntrack or packet capture.
- Writes rows and sends a NOTIFY in the same transaction; the correlator, TI and
  response workers do the work. A lost NOTIFY is harmless: every worker also sweeps.
- Response requests: validates and authorizes them, stores them in response_commands,
  and returns. It never executes a gateway command itself.

Run: uvicorn --factory server.api:create_app (needs NEXUS_DB_URL; see server/README.md
for HTTPS and the session settings).
Route handlers are plain `def`: FastAPI runs them in its I/O thread pool, which is only
used for the blocking database calls. The one exception is /stream, which is async and waits
on its own psycopg LISTEN connection.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Annotated, Any, Literal

import psycopg
from fastapi import Body, Depends, FastAPI, Header, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    JSONResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import Engine, func, select, tuple_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from starlette.background import BackgroundTask

from nexus_contracts import (
    Heartbeat,
    Incident,
    ResponseCommand,
    ResponseResult,
    validate_against_schema,
)
from server import auth, correlator, db, response, ti
from server.config import Settings, load_settings
from server.payload import check_document, check_incident

log = logging.getLogger("nexus.api")

PREFIX = "/api/v1"
NOTIFY_INCIDENT = "nexus_incident"
TI_HASHES_BATCH = 5000


JsonBody = Annotated[Any, Body()]


class ApiError(Exception):
    def __init__(
        self, status: int, error: str, details: list[str] | None = None
    ) -> None:
        self.status = status
        self.error = error
        self.details = details or []


SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


@dataclass(frozen=True)
class Principal:
    kind: str  # "endpoint", "dashboard" (shared bearer token) or "analyst" (session)
    endpoint_id: str | None = None
    session: auth.SessionInfo | None = None


class LoginRequest(BaseModel):
    """Body of POST /auth/login. Server-only, not a contract object."""

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=auth.MAX_PASSWORD_LEN)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _validate(schema: str, model: type, body: Any) -> Any:
    """JSON Schema first, then the Pydantic model. 400 with details on failure."""
    if not isinstance(body, dict):
        raise ApiError(
            400, "schema validation failed", ["<root>: body must be a JSON object"]
        )
    errors = validate_against_schema(schema, body)
    if errors:
        raise ApiError(400, "schema validation failed", errors[:20])
    try:
        return model.model_validate(body)
    except ValidationError as exc:
        details = [
            f"{'/'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        ]
        raise ApiError(400, "model validation failed", details[:20]) from exc


def authenticate(
    request: Request, authorization: Annotated[str, Header()] = ""
) -> Principal:
    """Bearer header first (the contract, unchanged), else the session cookie.

    A request that carries an Authorization header never falls back to the cookie.
    Cookie requests that change state must pass the CSRF + Origin check.
    """
    if authorization:
        return _bearer(request, authorization)
    cookie = request.cookies.get(auth.COOKIE_NAME)
    if not cookie:
        raise ApiError(401, "missing or invalid token")
    settings: Settings = request.app.state.settings
    engine: Engine = request.app.state.engine
    with engine.begin() as conn:
        session = auth.lookup_session(
            conn, cookie, _now(), timedelta(minutes=settings.session_idle_minutes)
        )
    if session is None:
        raise ApiError(401, "missing or invalid token")
    if request.method not in SAFE_METHODS:
        _require_csrf(request, settings, session)
    return Principal("analyst", session=session)


def _require_csrf(
    request: Request, settings: Settings, session: auth.SessionInfo
) -> None:
    if not auth.csrf_ok(
        session.csrf_token, request.headers.get(auth.CSRF_HEADER)
    ) or not auth.origin_allowed(
        request.headers.get("origin"),
        request.headers.get("referer"),
        settings.allowed_origins,
    ):
        raise ApiError(403, "csrf check failed")


def _bearer(request: Request, authorization: str) -> Principal:
    settings: Settings = request.app.state.settings
    engine: Engine = request.app.state.engine
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise ApiError(401, "missing or invalid token")
    if settings.dashboard_token and hmac.compare_digest(
        token.encode("utf-8"), settings.dashboard_token.encode("utf-8")
    ):
        return Principal("dashboard")
    with engine.connect() as conn:
        endpoint_id = conn.execute(
            select(db.endpoints.c.endpoint_id).where(
                db.endpoints.c.token_hash == hash_token(token)
            )
        ).scalar_one_or_none()
    if endpoint_id is None:
        raise ApiError(401, "missing or invalid token")
    return Principal("endpoint", endpoint_id)


Auth = Annotated[Principal, Depends(authenticate)]


def require_reader(principal: Principal) -> None:
    """Dashboard reads: the shared dashboard token or any logged-in analyst."""
    if principal.kind not in ("dashboard", "analyst"):
        raise ApiError(401, "dashboard token required")


def require_responder(principal: Principal) -> None:
    """Pin and response actions (R5/R8): dashboard token or a 'responder' analyst."""
    require_reader(principal)
    if principal.kind == "analyst" and (
        principal.session is None or principal.session.role != "responder"
    ):
        raise ApiError(403, "forbidden")


def requested_by(principal: Principal) -> str:
    """ResponseCommand.requested_by for a manual action ('user:<name>' per schema)."""
    if principal.kind == "analyst" and principal.session is not None:
        return f"user:{principal.session.username}"
    return "user:dashboard-token"


def _session_body(session: auth.SessionInfo) -> dict[str, Any]:
    return {
        "username": session.username,
        "role": session.role,
        "csrf_token": session.csrf_token,
        "expires_utc": db.iso_utc(session.expires_utc),
    }


class SecurityHeaders:
    """Plain ASGI middleware (keeps streaming responses such as SSE intact)."""

    BASE = (
        (b"x-content-type-options", b"nosniff"),
        (b"referrer-policy", b"no-referrer"),
        (b"x-frame-options", b"DENY"),
        (
            b"content-security-policy",
            (
                b"default-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                b"form-action 'self'"
            ),
        ),
    )

    def __init__(self, app: Any, hsts: bool) -> None:
        self.app = app
        self.hsts = hsts

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path: str = scope["path"]
        no_store = path.startswith((PREFIX, "/auth"))

        async def _send(message: Any) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                headers.extend(self.BASE)
                if self.hsts:
                    headers.append((b"strict-transport-security", b"max-age=31536000"))
                if no_store:
                    headers.append((b"cache-control", b"no-store"))
                message["headers"] = headers
            await send(message)

        await self.app(scope, receive, _send)


def create_app(
    engine: Engine | None = None, settings: Settings | None = None
) -> FastAPI:
    settings = settings or load_settings()
    engine = engine or db.get_engine(settings.db_url)
    app = FastAPI(title="NEXUS Server API", version="1.0")
    app.state.settings = settings
    app.state.engine = engine

    @app.exception_handler(ApiError)
    def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        body: dict[str, Any] = {"error": exc.error}
        if exc.details:
            # A schema message can quote a lone surrogate from the body; keep the reply encodable.
            body["details"] = [
                d.encode("utf-8", "replace").decode("utf-8") for d in exc.details
            ]
        return JSONResponse(status_code=exc.status, content=body)

    @app.exception_handler(Exception)
    def _internal_error(_: Request, exc: Exception) -> JSONResponse:
        # Never echo database errors (they can quote the document). Transient DB failures
        # stay 5xx so agents retry them.
        # Log only the exception class and SQLSTATE: SQLAlchemy parameters and psycopg
        # DETAIL/CONTEXT can quote the document (review N2).
        orig = getattr(exc, "orig", None)
        log.error(
            "unhandled error",
            extra={
                "fields": {
                    "error_class": type(exc).__name__,
                    "cause_class": type(orig).__name__ if orig is not None else None,
                    "sqlstate": getattr(orig, "sqlstate", None),
                }
            },
        )
        return JSONResponse(status_code=500, content={"error": "internal error"})

    @app.exception_handler(RequestValidationError)
    def _bad_request(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = [
            f"{'/'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors()
        ]
        return JSONResponse(
            status_code=400, content={"error": "bad request", "details": details[:20]}
        )

    def require_endpoint(principal: Principal, endpoint_id: str) -> None:
        if principal.kind != "endpoint" or principal.endpoint_id != endpoint_id:
            raise ApiError(401, "token is not valid for this endpoint")

    app.add_middleware(SecurityHeaders, hsts=settings.tls_enabled)
    lifetime = timedelta(hours=settings.session_max_hours)

    # ---------- browser session layer (R3c, outside the /api/v1 contract) ----------
    @app.post("/auth/login")
    def login(request: Request, body: JsonBody) -> JSONResponse:
        if not auth.origin_allowed(
            request.headers.get("origin"),
            request.headers.get("referer"),
            settings.allowed_origins,
        ):
            raise ApiError(403, "csrf check failed")
        try:
            creds = LoginRequest.model_validate(body)
        except ValidationError as exc:
            raise ApiError(
                400, "bad request", ["username and password required"]
            ) from exc
        # auth.login manages its own short connections; none is held during scrypt.
        result = auth.login(engine, creds.username, creds.password, _now(), lifetime)
        if result is None:
            ref = auth.log_ref(creds.username.strip().lower())
            log.warning("login failed", extra={"fields": {"analyst_ref": ref}})
            raise ApiError(401, "invalid credentials")
        token, session = result
        log.info("login", extra={"fields": {"analyst": session.username}})
        response = JSONResponse(content=_session_body(session))
        response.set_cookie(
            auth.COOKIE_NAME,
            token,
            max_age=int(lifetime.total_seconds()),
            path="/",
            secure=True,
            httponly=True,
            samesite="strict",
        )
        return response

    @app.post("/auth/logout")
    def logout(request: Request, principal: Auth) -> Response:
        if principal.kind != "analyst" or principal.session is None:
            raise ApiError(401, "missing or invalid token")
        with engine.begin() as conn:
            auth.revoke_session(conn, request.cookies[auth.COOKIE_NAME], _now())
        log.info("logout", extra={"fields": {"analyst": principal.session.username}})
        response = Response(status_code=204)
        response.delete_cookie(
            auth.COOKIE_NAME, path="/", secure=True, httponly=True, samesite="strict"
        )
        return response

    @app.get("/auth/session")
    def current_session(principal: Auth) -> dict[str, Any]:
        if principal.kind != "analyst" or principal.session is None:
            raise ApiError(401, "missing or invalid token")
        return _session_body(principal.session)

    _mount_dashboard(app, settings.dashboard_dist)

    @app.post(f"{PREFIX}/incidents")
    def upsert_incident(body: JsonBody, principal: Auth) -> dict[str, Any]:
        inc: Incident = _validate("incident", Incident, body)
        errors = check_incident(body)
        if errors:
            raise ApiError(400, "payload rejected", errors[:20])
        require_endpoint(principal, inc.endpoint_id)
        if not inc.incident_id.startswith(f"{inc.endpoint_id}:"):
            raise ApiError(
                400,
                "schema validation failed",
                ["incident_id: must start with '<endpoint_id>:'"],
            )
        status = _store_incident(engine, body, inc)
        log.info(
            "incident upsert",
            extra={
                "fields": {
                    "incident_id": inc.incident_id,
                    "incident_version": inc.incident_version,
                    "status": status,
                }
            },
        )
        return {
            "status": status,
            "incident_id": inc.incident_id,
            "incident_version": inc.incident_version,
        }

    @app.post(f"{PREFIX}/endpoints/{{endpoint_id}}/heartbeat")
    def heartbeat(
        endpoint_id: str,
        body: JsonBody,
        principal: Auth,
    ) -> dict[str, Any]:
        hb: Heartbeat = _validate("heartbeat", Heartbeat, body)
        errors = check_document(body, endpoint_id)
        if errors:
            raise ApiError(400, "payload rejected", errors[:20])
        require_endpoint(principal, endpoint_id)
        if hb.endpoint_id != endpoint_id:
            raise ApiError(
                400, "schema validation failed", ["endpoint_id: does not match the URL"]
            )
        now = _now()
        with engine.begin() as conn:
            conn.execute(
                db.endpoints.update()
                .where(db.endpoints.c.endpoint_id == endpoint_id)
                .values(
                    os=hb.os,
                    ip_addresses=hb.ip_addresses,
                    last_heartbeat_utc=now,
                    clock_offset_ms=hb.clock_offset_ms,
                    agent_version=hb.agent_version,
                    sensor_status=hb.sensor_status,
                    dry_run=hb.dry_run,
                )
            )
            version = _ti_version(conn)
        # TODO (R3b): emit SSE endpoint.heartbeat
        return {
            "server_time_utc": db.iso_utc(now),
            "ti_hashes_version": version,
            "config_hints": {},
        }

    @app.get(f"{PREFIX}/ti/hashes")
    def ti_hashes(
        principal: Auth,
        if_none_match: Annotated[str, Header()] = "",
    ) -> Response:
        """Newline-separated lowercase sha256 for NX-ANY-001 (MalwareBazaar + lab).
        Endpoint agents and dashboard readers may fetch it."""
        if principal.kind != "endpoint":
            require_reader(principal)
        # Version and body come from one REPEATABLE READ snapshot, so a feed load that
        # commits meanwhile cannot put a newer body under the older ETag.
        conn = engine.connect().execution_options(
            isolation_level="REPEATABLE READ", postgresql_readonly=True
        )
        try:
            conn.begin()
            etag = f'"{_ti_version(conn)}"'
        except Exception:
            conn.close()
            raise
        headers = {"ETag": etag, "Cache-Control": "no-cache"}
        if _etag_matches(if_none_match, etag):
            conn.close()
            return Response(status_code=304, headers=headers)
        # The background task closes the snapshot connection even if the body is never
        # iterated (closing twice is harmless).
        return StreamingResponse(
            _iter_hashes(conn),
            media_type="text/plain; charset=utf-8",
            headers=headers,
            background=BackgroundTask(conn.close),
        )

    @app.get(f"{PREFIX}/incidents")
    def list_incidents(
        principal: Auth,
        status: Literal["open", "closed"] | None = None,
        endpoint_id: str | None = None,
        severity: Literal["low", "medium", "high", "critical"] | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 50,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> dict[str, Any]:
        require_reader(principal)
        t = db.incidents
        where = []
        if status is not None:
            where.append(t.c.status == status)
        if endpoint_id is not None:
            where.append(t.c.endpoint_id == endpoint_id)
        if severity is not None:
            where.append(t.c.severity == severity)
        # One read-only REPEATABLE READ snapshot: total and items cannot disagree
        # when an incident is stored between the statements.
        with (
            engine.connect().execution_options(
                isolation_level="REPEATABLE READ", postgresql_readonly=True
            ) as conn,
            conn.begin(),
        ):
            total = conn.execute(
                select(func.count()).select_from(t).where(*where)
            ).scalar_one()
            rows = conn.execute(
                select(t)
                .where(*where)
                .order_by(
                    t.c.detected_at_utc.desc().nulls_last(),
                    t.c.endpoint_id,
                    t.c.incident_id,
                )
                .limit(limit)
                .offset(offset)
            ).all()
            items = incident_summaries(conn, rows)
        return {"items": items, "total": total}

    @app.get(f"{PREFIX}/incidents/{{incident_id}}")
    def get_incident(incident_id: str, principal: Auth) -> JSONResponse:
        require_reader(principal)
        with engine.connect() as conn:
            view = assemble_view(conn, incident_id)
        if view is None:
            raise ApiError(404, "incident not found")
        return JSONResponse(content=view)

    @app.post(f"{PREFIX}/incidents/{{incident_id}}/correlations/{{connection_id}}/pin")
    def pin_correlation(
        incident_id: str, connection_id: str, body: JsonBody, principal: Auth
    ) -> JSONResponse:
        """Analyst pins one stored candidate of an ambiguous correlation (section 5.3)."""
        require_responder(principal)
        gateway_connection_id, note = _pin_body(body, incident_id, connection_id)
        out = _pin(
            engine, principal, incident_id, connection_id, gateway_connection_id, note
        )
        return JSONResponse(content=out)

    @app.get(f"{PREFIX}/endpoints/{{endpoint_id}}/commands")
    def poll_commands(endpoint_id: str, principal: Auth) -> list[dict[str, Any]]:
        """Agent poll (every 5 s): queued commands for this endpoint become delivered."""
        require_endpoint(principal, endpoint_id)
        return _deliver_commands(engine, settings.response, endpoint_id)

    @app.post(f"{PREFIX}/commands/{{command_id}}/result")
    def post_result(command_id: str, body: JsonBody, principal: Auth) -> dict[str, Any]:
        if principal.kind != "endpoint" or principal.endpoint_id is None:
            raise ApiError(401, "endpoint token required")
        res: ResponseResult = _validate("response_result", ResponseResult, body)
        errors = check_document(body)
        if errors:
            raise ApiError(400, "payload rejected", errors[:20])
        if res.command_id != command_id:
            raise ApiError(
                400, "schema validation failed", ["command_id: does not match the URL"]
            )
        if res.executor != principal.endpoint_id:
            raise ApiError(
                400, "schema validation failed", ["executor: must be your endpoint_id"]
            )
        status = _store_result(engine, principal.endpoint_id, res)
        return {"status": status, "command_id": command_id}

    @app.post(f"{PREFIX}/response/commands", status_code=201)
    def create_command(body: JsonBody, principal: Auth) -> JSONResponse:
        """Manual response command (R8a). Stored as queued + NOTIFY; never executed here."""
        require_responder(principal)
        cmd: ResponseCommand = _validate("response_command", ResponseCommand, body)
        # NUL, id length, timestamps -> 400, not 500. created_utc is ignored (the
        # server sets it), so a valid offset form such as +00:00 is not refused.
        errors = check_document({k: v for k, v in body.items() if k != "created_utc"})
        if errors:
            raise ApiError(400, "payload rejected", errors[:20])
        out = _create_command(engine, settings.response, principal, cmd)
        return JSONResponse(status_code=201, content=out)

    @app.get(f"{PREFIX}/response/commands")
    def list_commands(
        principal: Auth, limit: Annotated[int, Query(ge=1, le=500)] = 100
    ) -> list[dict[str, Any]]:
        require_reader(principal)
        rc = db.response_commands
        with engine.connect() as conn:
            history = response_history(
                conn,
                None,
                [rc.c.created_utc.desc(), rc.c.command_id.desc()],
                limit,
            )
        # openapi: result is a ResponseResult object, so leave it out until one exists.
        return [
            h if h["result"] is not None else {"command": h["command"]} for h in history
        ]

    # ---------- network (R6 V5c) ----------
    @app.get(f"{PREFIX}/network/alerts")
    def list_network_alerts(
        principal: Auth,
        linked: bool | None = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
    ) -> JSONResponse:
        require_reader(principal)
        na, gf = db.network_alerts, db.gateway_flows
        query = (
            select(na, *[c.label(f"flow__{c.name}") for c in gf.c])
            .select_from(na.outerjoin(gf, gf.c.flow_id == na.c.flow_id))
            .order_by(na.c.created_utc.desc().nulls_last(), na.c.alert_id)
            .limit(limit)
        )
        if linked is not None:
            query = query.where(
                na.c.incident_id.is_not(None) if linked else na.c.incident_id.is_(None)
            )
        with engine.connect() as conn:
            rows = conn.execute(query).all()
        return JSONResponse(content=[_network_alert(r) for r in rows])

    @app.get(f"{PREFIX}/network/flows/{{flow_id}}")
    def get_flow(flow_id: str, principal: Auth) -> JSONResponse:
        require_reader(principal)
        with engine.connect() as conn:
            row = conn.execute(
                select(db.gateway_flows).where(db.gateway_flows.c.flow_id == flow_id)
            ).first()
        if row is None:
            raise ApiError(404, "flow not found")
        return JSONResponse(content=_flow(row))

    # ---------- server-sent events (R6 V5c) ----------
    app.state.open_streams = 0

    @app.get(f"{PREFIX}/stream")
    async def stream(request: Request, principal: Auth) -> Response:
        require_reader(principal)
        if app.state.open_streams >= SSE_MAX_STREAMS:
            raise ApiError(503, "too many open streams")
        app.state.open_streams += 1
        listener = None
        try:
            listener = await psycopg.AsyncConnection.connect(
                _libpq_url(engine), autocommit=True
            )
            for channel in SSE_CHANNELS:
                await listener.execute(f"LISTEN {channel}")
        except BaseException:
            app.state.open_streams -= 1
            if listener is not None:
                await listener.close()
            raise
        cookie = (
            request.cookies.get(auth.COOKIE_NAME)
            if principal.kind == "analyst"
            else None
        )
        log.info("stream opened", extra={"fields": {"principal": principal.kind}})
        return StreamingResponse(
            _events(request, listener, engine, app, cookie),
            media_type="text/event-stream",
            headers={"x-accel-buffering": "no"},
        )

    return app


# Server-sent events. One LISTEN connection per open stream: the lab has a handful of
# dashboards, so a broker or a shared fan-out is not needed (AGENTS.md: simplest working).
NOTIFY_ALERT = "nexus_alert"  # flows.NOTIFY_ALERT: payload alert_id
NOTIFY_EVENT = "nexus_event"  # ti.NOTIFY_EVENT: payload {type, id, payload_summary}
SSE_CHANNELS = (NOTIFY_INCIDENT, NOTIFY_ALERT, NOTIFY_EVENT)
# Accepted from nexus_event: incident.updated (nexus-ti, R7) and response.updated
# (nexus-api command routes and the nexus-response worker, R8).
SSE_FORWARDED_TYPES = frozenset({"incident.updated", "response.updated"})
SSE_MAX_STREAMS = 10
SSE_KEEPALIVE_SECONDS = 15.0


def _libpq_url(engine: Engine) -> str:
    return engine.url.set(drivername="postgresql").render_as_string(hide_password=False)


async def _events(
    request: Request,
    listener: Any,
    engine: Engine,
    app: FastAPI,
    cookie: str | None,
) -> AsyncIterator[str]:
    """text/event-stream body: one event per NOTIFY, a comment line as keep-alive.
    data is JSON {type, id, payload_summary} (openapi /stream). A stream opened with a
    session cookie ends once that session is no longer valid (logout, revoke, disable,
    expiry or idle timeout): it is re-checked every keep-alive period, without refreshing
    last_seen_utc."""
    try:
        yield ": connected\n\n"
        while not await request.is_disconnected():
            if cookie is not None and not await run_in_threadpool(
                _session_alive, engine, request.app.state.settings, cookie
            ):
                yield ": session ended\n\n"
                return
            quiet = True
            # notifies() yields each NOTIFY as it arrives and ends after the timeout.
            async for n in listener.notifies(timeout=SSE_KEEPALIVE_SECONDS):
                quiet = False
                event = await run_in_threadpool(_event, engine, n.channel, n.payload)
                if event is not None:
                    yield f"event: {event['type']}\ndata: {json.dumps(event)}\n\n"
            if quiet:
                yield ": keep-alive\n\n"
    finally:
        app.state.open_streams -= 1
        await listener.close()


def _session_alive(engine: Engine, settings: Settings, cookie: str) -> bool:
    idle = timedelta(minutes=settings.session_idle_minutes)
    with engine.connect() as conn:
        return auth.lookup_session(conn, cookie, _now(), idle, touch=False) is not None


def _event(engine: Engine, channel: str, payload: str) -> dict[str, Any] | None:
    """Event for one NOTIFY, or None when its row is gone or the payload is not ours."""
    if channel == NOTIFY_EVENT:
        try:
            p = json.loads(payload)
        except ValueError:
            return None
        if (
            not isinstance(p, dict)
            or not isinstance(p.get("type"), str)  # a list would raise TypeError
            or p.get("type") not in SSE_FORWARDED_TYPES
            or not isinstance(p.get("id"), str)
            or not isinstance(p.get("payload_summary"), dict)
        ):
            return None
        return {
            "type": p["type"],
            "id": p["id"],
            "payload_summary": p["payload_summary"],
        }
    if channel == NOTIFY_INCIDENT:
        try:
            p = json.loads(payload)
            version = int(p["incident_version"])
            incident_id, endpoint_id = str(p["incident_id"]), str(p["endpoint_id"])
        except (ValueError, KeyError, TypeError):
            return None
        return {
            "type": "incident.created" if version == 1 else "incident.updated",
            "id": incident_id,
            "payload_summary": {
                "endpoint_id": endpoint_id,
                "incident_version": version,
            },
        }
    if channel != NOTIFY_ALERT:
        return None
    na = db.network_alerts
    with engine.connect() as conn:
        row = conn.execute(select(na).where(na.c.alert_id == payload)).first()
    if row is None:
        return None
    return {
        "type": "network_alert.created",
        "id": row.alert_id,
        "payload_summary": _clean(
            {
                "gateway_connection_id": row.gateway_connection_id,
                "ml_score": row.ml_score,
                "incident_id": row.incident_id,
            }
        ),
    }


def _mount_dashboard(app: FastAPI, dist: str | None) -> None:
    """Serve the built SPA at /ui (same origin as /api/v1), with history fallback:
    an unknown path without a file extension gets index.html."""
    if not dist or not Path(dist).is_dir():
        return
    root = Path(dist).resolve()
    index = root / "index.html"

    @app.get("/ui", include_in_schema=False)
    def ui_root() -> RedirectResponse:
        return RedirectResponse("/ui/", status_code=308)

    @app.get("/ui/{path:path}", include_in_schema=False)
    def ui_file(path: str) -> Response:
        target = (root / path).resolve()
        if target.is_relative_to(root) and target.is_file():
            return FileResponse(target)
        if "." not in Path(path).name and index.is_file():
            return FileResponse(index)
        raise ApiError(404, "not found")


def _store_incident(engine: Engine, document: dict[str, Any], inc: Incident) -> str:
    """Upsert one incident. Returns 'stored', 'duplicate' or 'stale'.

    One INSERT ... ON CONFLICT DO UPDATE WHERE stored_version < new_version, so two
    concurrent posts of the same incident cannot both win.
    """
    t = db.incidents
    stmt = pg_insert(t).values(
        endpoint_id=inc.endpoint_id,
        incident_id=inc.incident_id,
        incident_version=inc.incident_version,
        document=document,
        status=inc.status,
        severity=inc.severity,
        detected_at_utc=db.parse_utc(inc.detected_at_utc),
        received_at_utc=_now(),
    )
    ex = stmt.excluded
    stmt = stmt.on_conflict_do_update(
        index_elements=[t.c.endpoint_id, t.c.incident_id],
        set_={
            "incident_version": ex.incident_version,
            "document": ex.document,
            "status": ex.status,
            "severity": ex.severity,
            "detected_at_utc": ex.detected_at_utc,
            "received_at_utc": ex.received_at_utc,
        },
        where=t.c.incident_version < ex.incident_version,
    ).returning(t.c.incident_version)

    key = (t.c.endpoint_id == inc.endpoint_id) & (t.c.incident_id == inc.incident_id)
    with engine.begin() as conn:
        if conn.execute(stmt).first() is None:
            current = conn.execute(select(t.c.incident_version).where(key)).scalar_one()
            return "duplicate" if current == inc.incident_version else "stale"
        ic = db.incident_connections
        conn.execute(
            ic.delete().where(
                (ic.c.endpoint_id == inc.endpoint_id)
                & (ic.c.incident_id == inc.incident_id)
            )
        )
        if inc.connections:
            conn.execute(
                ic.insert(),
                [
                    {
                        "endpoint_id": inc.endpoint_id,
                        "incident_id": inc.incident_id,
                        "connection_id": c.connection_id,
                        "protocol": c.protocol,
                        "src_ip": c.src_ip,
                        "src_port": c.src_port,
                        "dst_ip": c.dst_ip,
                        "dst_port": c.dst_port,
                        "direction": c.direction,
                        "first_seen_utc": db.parse_utc(c.first_seen_utc),
                    }
                    for c in inc.connections
                ],
            )
        payload = json.dumps(
            {
                "endpoint_id": inc.endpoint_id,
                "incident_id": inc.incident_id,
                "incident_version": inc.incident_version,
            }
        )
        conn.execute(select(func.pg_notify(NOTIFY_INCIDENT, payload)))
    # TODO (R3b): emit SSE incident.created / incident.updated
    return "stored"


def _create_command(
    engine: Engine,
    cfg: response.ResponseSettings,
    principal: Principal,
    cmd: ResponseCommand,
) -> dict[str, Any]:
    """Check, store (status queued) and NOTIFY one manual command. Returns the stored
    ResponseCommand. The client's command_id, requested_by, created_utc and status are
    ignored: the server sets them (Anas, R8 requirement)."""
    who = requested_by(principal)
    analyst_id = principal.session.analyst_id if principal.session else None
    now = _now()
    with engine.begin() as conn:
        # Deploy check: an analyst account named like the shared token would make its
        # requested_by indistinguishable from the token's. Checked on every request, so
        # an account created after start-up also blocks the route.
        if response.dashboard_token_accounts(conn):
            log.error(
                "response disabled: an analyst account is named dashboard-token",
                extra={"fields": {"check": "python -m server.manage check-response"}},
            )
            raise ApiError(503, "response commands disabled: deploy check failed")
        try:
            params = response.prepare(conn, cmd, cfg)
            response.lock(conn)
            if response.recent_by(conn, who, now - timedelta(minutes=1)) >= (
                cfg.rate_per_minute
            ):
                raise response.PolicyError("rate limit: too many commands", 429)
            dry_run = cmd.dry_run or cfg.force_dry_run
            if principal.kind == "dashboard" and not dry_run:
                # The shared token names no person: live actions need a session.
                raise response.PolicyError(
                    "the dashboard token may only create dry runs", 403
                )
            if (
                cmd.action in response.BLOCK_ACTIONS
                and not dry_run
                and response.active_blocks(conn, now) >= cfg.max_active_blocks
            ):
                raise response.PolicyError("too many active blocks", 429)
        except response.PolicyError as exc:
            log.info(
                "response command rejected",
                extra={
                    "fields": {
                        "action": cmd.action,
                        "requested_by": who,
                        "reason": exc.reason,
                    }
                },
            )
            raise ApiError(
                exc.status, "response command rejected", [exc.reason]
            ) from None
        stored = ResponseCommand.model_validate(
            {
                "command_id": f"cmd-{uuid.uuid4().hex}",
                "target_kind": cmd.target_kind,
                "endpoint_id": cmd.endpoint_id,
                "incident_id": cmd.incident_id,
                "action": cmd.action,
                "params": params,
                "requested_by": who,
                "created_utc": db.iso_utc(now),
                "dry_run": dry_run,
                "status": "queued",
            }
        )
        conn.execute(
            db.response_commands.insert().values(
                command_id=stored.command_id,
                target_kind=stored.target_kind,
                endpoint_id=stored.endpoint_id,
                incident_id=stored.incident_id,
                action=stored.action,
                params=params,
                requested_by=who,
                created_utc=now,
                status="queued",
                dry_run=dry_run,
                analyst_id=analyst_id,
            )
        )
        conn.execute(
            select(func.pg_notify(response.NOTIFY_RESPONSE, stored.command_id))
        )
    log.info(
        "response command queued",
        extra={
            "fields": {
                "command_id": stored.command_id,
                "action": stored.action,
                "requested_by": who,
                "analyst_id": analyst_id,
                "dry_run": dry_run,
            }
        },
    )
    return stored.model_dump(exclude_none=True)


def _command_doc(r: Any) -> dict[str, Any]:
    """A response_commands row -> contract ResponseCommand (validated, no None)."""
    return ResponseCommand.model_validate(
        {
            "command_id": r.command_id,
            "target_kind": r.target_kind,
            "endpoint_id": r.endpoint_id,
            "incident_id": r.incident_id,
            "action": r.action,
            "params": r.params,
            "requested_by": r.requested_by,
            "created_utc": _ts(r.created_utc),
            "dry_run": r.dry_run,
            "status": r.status,
        }
    ).model_dump(exclude_none=True)


def _deliver_commands(
    engine: Engine, cfg: response.ResponseSettings, endpoint_id: str
) -> list[dict[str, Any]]:
    """Mark this endpoint's queued, unexpired commands delivered and return them.
    SKIP LOCKED: two overlapping polls never get the same command. The forced dry-run
    switch applies at delivery too (Anas, review of #40): a live command queued before
    NEXUS_RESPONSE_DRY_RUN went back to true is sent, and stored, as a dry run."""
    rc = db.response_commands
    cutoff = _now() - timedelta(seconds=cfg.command_ttl_s)
    pick = (
        select(rc.c.command_id)
        .where(
            rc.c.target_kind == "endpoint",
            rc.c.endpoint_id == endpoint_id,
            rc.c.status == "queued",
            rc.c.created_utc > cutoff,
        )
        .order_by(rc.c.created_utc, rc.c.command_id)
        .limit(50)
        .with_for_update(skip_locked=True)
    )
    with engine.begin() as conn:
        rows = conn.execute(
            rc.update()
            .where(rc.c.command_id.in_(pick.scalar_subquery()))
            .values(
                status="delivered",
                dry_run=rc.c.dry_run | cfg.force_dry_run,
            )
            .returning(*rc.c)
        ).all()
        rows = sorted(rows, key=lambda r: (r.created_utc, r.command_id))
        for r in rows:
            response.notify_updated(conn, r.command_id, {"status": "delivered"})
    if rows:
        log.info(
            "commands delivered",
            extra={
                "fields": {
                    "endpoint_id": endpoint_id,
                    "command_ids": [r.command_id for r in rows],
                }
            },
        )
    return [_command_doc(r) for r in rows]


def _store_result(engine: Engine, endpoint_id: str, res: ResponseResult) -> str:
    """Store the first result of a delivered command. 'recorded' or 'duplicate'.
    Unknown or another endpoint's command = 404; a different second result = 409."""
    rc, rr = db.response_commands, db.response_results
    doc = res.model_dump(exclude_none=True)
    doc["executed_utc"] = db.iso_utc(db.parse_utc(res.executed_utc))
    with engine.begin() as conn:
        cmd = conn.execute(
            select(rc.c.status, rc.c.endpoint_id, rc.c.target_kind)
            .where(rc.c.command_id == res.command_id)
            .with_for_update()
        ).first()
        if (
            cmd is None
            or cmd.target_kind != "endpoint"
            or cmd.endpoint_id != endpoint_id
        ):
            raise ApiError(404, "command not found")
        old = conn.execute(
            select(rr.c.executed_utc, rr.c.status, rr.c.executor, rr.c.detail).where(
                rr.c.command_id == res.command_id
            )
        ).first()
        if old is not None:
            same = {
                "command_id": res.command_id,
                "executed_utc": _ts(old.executed_utc),
                "status": old.status,
                "executor": old.executor,
                "detail": old.detail or {},
            } == doc
            if same:
                return "duplicate"
            raise ApiError(409, "a different result is already recorded")
        if cmd.status != "delivered":
            raise ApiError(409, f"command is {cmd.status}, not delivered")
        conn.execute(
            rr.insert().values(
                command_id=res.command_id,
                executed_utc=db.parse_utc(res.executed_utc),
                status=res.status,
                detail=res.detail,
                executor=res.executor,
            )
        )
        conn.execute(
            rc.update()
            .where(rc.c.command_id == res.command_id)
            .values(status="completed")
        )
        response.notify_updated(
            conn, res.command_id, {"status": "completed", "result": res.status}
        )
    log.info(
        "command result recorded",
        extra={
            "fields": {
                "command_id": res.command_id,
                "endpoint_id": endpoint_id,
                "result": res.status,
            }
        },
    )
    return "recorded"


def response_history(
    conn: Any, where: Any, order_by: list[Any], limit: int | None = None
) -> list[dict[str, Any]]:
    """[{command, result|None}] from response_commands + response_results."""
    rc, rr = db.response_commands, db.response_results
    stmt = (
        select(
            rc,
            rr.c.executed_utc,
            rr.c.status.label("result_status"),
            rr.c.detail,
            rr.c.executor,
        )
        .outerjoin(rr, rr.c.command_id == rc.c.command_id)
        .order_by(*order_by)
    )
    if where is not None:
        stmt = stmt.where(where)
    if limit is not None:
        stmt = stmt.limit(limit)
    history = []
    for r in conn.execute(stmt).all():
        command = _clean(
            {
                "command_id": r.command_id,
                "target_kind": r.target_kind,
                "endpoint_id": r.endpoint_id,
                "incident_id": r.incident_id,
                "action": r.action,
                "params": r.params,
                "requested_by": r.requested_by,
                "created_utc": _ts(r.created_utc),
                "dry_run": r.dry_run,
                "status": r.status,
            }
        )
        result = None
        if r.executor is not None:
            result = {
                "command_id": r.command_id,
                "executed_utc": _ts(r.executed_utc),
                "status": r.result_status,
                "executor": r.executor,
                "detail": r.detail or {},
            }
        history.append({"command": command, "result": result})
    return history


def _ti_version(conn: Any) -> str:
    return ti.hashlist_version(conn)


def _etag_matches(header: str, etag: str) -> bool:
    """If-None-Match: '*', or a list of (possibly weak) ETags."""
    tags = [t.strip() for t in header.split(",") if t.strip()]
    return "*" in tags or any(t.removeprefix("W/") == etag for t in tags)


def _iter_hashes(conn: Any) -> Any:
    """Stream the list from a server-side cursor in the caller's snapshot: constant
    memory even for the full MalwareBazaar export. Closes the connection at the end
    or when the client goes away."""
    t = db.ti_indicators
    try:
        result = conn.execute(
            select(t.c.value)
            .where(t.c.type == "sha256")
            .order_by(t.c.value)
            .execution_options(yield_per=TI_HASHES_BATCH)
        )
        for part in result.scalars().partitions():
            yield "".join(f"{v}\n" for v in part)
    finally:
        conn.close()


def _enrichment(conn: Any, inc: Any) -> list[dict[str, Any]]:
    """server.enrichment of the current version, most important verdict first."""
    e = db.incident_enrichment
    rows = conn.execute(
        select(e).where(
            (e.c.endpoint_id == inc.endpoint_id)
            & (e.c.incident_id == inc.incident_id)
            & (e.c.incident_version == inc.incident_version)
        )
    ).all()
    rows = sorted(
        rows,
        key=lambda r: (
            ti.VERDICT_ORDER.get(r.verdict, 9),
            ti.TYPE_ORDER.get(r.indicator_type, 9),
            r.value,
            r.source,
        ),
    )
    return [
        {
            "indicator_type": r.indicator_type,
            "value": r.value,
            "source": r.source,
            "verdict": r.verdict,
            "tags": list(r.tags or []),
            "detail": r.detail or {},
            "fetched_utc": _ts(r.fetched_utc),
        }
        for r in rows
    ]


def _clean(d: dict[str, Any]) -> dict[str, Any]:
    """exclude_none for rows read back from the database."""
    return {k: v for k, v in d.items() if v is not None}


def _ip(v: Any) -> str | None:
    return str(v) if v is not None else None


def _ts(v: datetime | None) -> str | None:
    return db.iso_utc(v) if v is not None else None


def _gateway_connection(row: Any, flow_ids: list[str]) -> dict[str, Any]:
    return _clean(
        {
            "gateway_connection_id": row.gateway_connection_id,
            "protocol": row.protocol,
            "orig_src_ip": _ip(row.orig_src_ip),
            "orig_src_port": row.orig_src_port,
            "orig_dst_ip": _ip(row.orig_dst_ip),
            "orig_dst_port": row.orig_dst_port,
            "first_seen_utc": _ts(row.first_seen_utc),
            "last_seen_utc": _ts(row.last_seen_utc),
            "ingress_interface": row.ingress_interface,
            "src_endpoint_id": row.src_endpoint_id,
            "dst_endpoint_id": row.dst_endpoint_id,
            "packets_orig": row.packets_orig,
            "bytes_orig": row.bytes_orig,
            "packets_reply": row.packets_reply,
            "bytes_reply": row.bytes_reply,
            "state": row.state,
            "scope": row.scope,
            "flow_ids": flow_ids,
        }
    )


def _network_alert(row: Any) -> dict[str, Any]:
    """NetworkAlert (openapi) from a network_alerts row joined with its flow."""
    out = {
        "alert_id": row.alert_id,
        "gateway_connection_id": row.gateway_connection_id,
        "created_utc": _ts(row.created_utc),
        "incident_id": row.incident_id,  # null is allowed and meaningful (not linked)
    }
    out = {k: v for k, v in out.items() if v is not None or k == "incident_id"}
    if row.flow__flow_id is not None:
        fields = {c.name: getattr(row, f"flow__{c.name}") for c in db.gateway_flows.c}
        out["flow"] = _flow(SimpleNamespace(**fields))
    return out


def _flow(row: Any) -> dict[str, Any]:
    out = _clean(
        {
            "flow_id": row.flow_id,
            "gateway_connection_id": row.gateway_connection_id,
            "duplicate_of": row.duplicate_of,
            "capture_interface": row.capture_interface,
            "protocol": row.protocol,
            "src_ip": _ip(row.src_ip),
            "src_port": row.src_port,
            "dst_ip": _ip(row.dst_ip),
            "dst_port": row.dst_port,
            "first_seen_utc": _ts(row.first_seen_utc),
            "last_seen_utc": _ts(row.last_seen_utc),
            "application_name": row.application_name,
            "feature_version": row.feature_version,
            "features": row.features,
            "scope": row.scope,
        }
    )
    if row.ml_label is not None:
        out["ml"] = _clean(
            {
                "label": row.ml_label,
                "score": row.ml_score,
                "threshold": row.ml_threshold,
                "model_version": row.model_version,
                "feature_version": row.feature_version,
                "predicted_at_utc": _ts(row.ml_predicted_utc),
            }
        )
    return out


CORRELATION_STATES = ("matched", "ambiguous", "pending", "unmatched")


def incident_summaries(conn: Any, rows: list[Any]) -> list[dict[str, Any]]:
    """IncidentSummary (contracts/openapi.yaml) for a page of incidents rows.

    Fields come from the stored endpoint document. Two grouped statements cover the
    whole page, whatever its size: correlation_summary counts the current version's
    correlation rows by state, and ml_suspicious counts distinct flows labelled
    "suspicious" on the matched gateway connections (duplicates of a flow seen on
    another interface are not counted twice).
    """
    if not rows:
        return []
    keys = [(r.endpoint_id, r.incident_id, r.incident_version) for r in rows]
    ic, gf = db.incident_correlations, db.gateway_flows
    key_cols = (ic.c.endpoint_id, ic.c.incident_id, ic.c.incident_version)
    on_page = tuple_(*key_cols).in_(keys)

    states: dict[tuple[str, str, int], dict[str, int]] = {}
    for ep, iid, ver, state, n in conn.execute(
        select(*key_cols, ic.c.state, func.count())
        .where(on_page)
        .group_by(*key_cols, ic.c.state)
    ):
        states.setdefault((ep, iid, ver), {})[state] = n

    suspicious = {
        (ep, iid, ver): n
        for ep, iid, ver, n in conn.execute(
            select(*key_cols, func.count(gf.c.flow_id.distinct()))
            .select_from(
                ic.join(gf, gf.c.gateway_connection_id == ic.c.gateway_connection_id)
            )
            .where(
                on_page
                & (ic.c.state == "matched")
                & (gf.c.ml_label == "suspicious")
                & gf.c.duplicate_of.is_(None)
            )
            .group_by(*key_cols)
        )
    }

    out = []
    for r, key in zip(rows, keys, strict=True):
        counts = states.get(key, {})
        summary = {s: counts.get(s, 0) for s in CORRELATION_STATES}
        summary["ml_suspicious"] = suspicious.get(key, 0)
        out.append(_summary_fields(r.document, summary))
    return out


def _summary_fields(doc: dict[str, Any], summary: dict[str, int]) -> dict[str, Any]:
    out = {
        k: doc[k]
        for k in (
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
        )
        if doc.get(k) is not None
    }
    # Incident.title is optional but IncidentSummary.title is required: fall back to
    # the incident id, a label the dashboard can show, never an invented description.
    out.setdefault("title", doc["incident_id"])
    out["correlation_summary"] = summary
    local = (doc.get("local_response") or {}).get("status")
    if local is not None:
        out["local_response_status"] = local
    return out


PIN_NOTE_MAX = 1000
_PIN_FIELDS = frozenset({"gateway_connection_id", "note"})


def _pin_body(body: Any, incident_id: str, connection_id: str) -> tuple[str, str]:
    """openapi pin body: {gateway_connection_id, note}, both strings. 400 otherwise."""
    if not isinstance(body, dict):
        raise ApiError(
            400, "schema validation failed", ["<root>: body must be a JSON object"]
        )
    errors = [
        f"{k}: required string"
        for k in ("gateway_connection_id", "note")
        if not isinstance(body.get(k), str)
    ]
    errors += [f"{k}: unknown field" for k in sorted(body) if k not in _PIN_FIELDS]
    if errors:
        raise ApiError(400, "schema validation failed", errors[:20])
    if not body["gateway_connection_id"]:
        errors.append("gateway_connection_id: must not be empty")
    # The note is the only record of why the analyst chose this candidate.
    note = body["note"].strip()
    if not note:
        errors.append("note: must not be blank")
    if len(note) > PIN_NOTE_MAX:
        errors.append(f"note: at most {PIN_NOTE_MAX} characters")
    # NUL and id length in the body and the path -> 400, not a database error.
    errors += check_document(
        {**body, "incident_id": incident_id, "connection_id": connection_id}
    )
    if errors:
        raise ApiError(400, "payload rejected", errors[:20])
    return body["gateway_connection_id"], note


def _pin(
    engine: Engine,
    principal: Principal,
    incident_id: str,
    connection_id: str,
    gateway_connection_id: str,
    note: str,
) -> dict[str, Any]:
    """Turn an ambiguous correlation of the incident's current version into matched.

    Only a candidate the correlator stored can be pinned. The row keeps its candidate
    list, gets basis inferred (correlator.pin), and the connection's unlinked network
    alerts get the incident, as on a correlator match (02-CORRELATION section 5.4).
    The correlator never overwrites it: it only rewrites pending rows.
    """
    who = requested_by(principal)
    analyst_id = principal.session.analyst_id if principal.session else None
    now = _now()
    ic = db.incident_correlations
    with engine.begin() as conn:
        inc = conn.execute(
            select(
                db.incidents.c.endpoint_id,
                db.incidents.c.incident_id,
                db.incidents.c.incident_version,
            ).where(db.incidents.c.incident_id == incident_id)
            # FOR SHARE: a new incident version cannot be stored before this commits,
            # so the pin never lands on a version that is no longer current.
            .with_for_update(read=True)
        ).first()
        if inc is None:
            raise ApiError(404, "incident not found")
        row = conn.execute(
            select(ic)
            .where(
                (ic.c.endpoint_id == inc.endpoint_id)
                & (ic.c.incident_id == inc.incident_id)
                & (ic.c.incident_version == inc.incident_version)
                & (ic.c.connection_id == connection_id)
            )
            .with_for_update()
        ).first()
        if row is None:
            raise ApiError(404, "correlation not found")
        if row.state != "ambiguous":
            raise ApiError(
                409, "correlation is not ambiguous", [f"state is {row.state}"]
            )
        candidates = row.candidates or []
        chosen = next(
            (
                c
                for c in candidates
                if c.get("gateway_connection_id") == gateway_connection_id
            ),
            None,
        )
        if chosen is None:
            raise ApiError(
                422,
                "not a stored candidate of this correlation",
                [gateway_connection_id],
            )
        text = f"{correlator.PIN_NOTE_PREFIX} by {who}: {note}"
        corr = correlator.pin(
            connection_id,
            gateway_connection_id,
            now=now,
            note=text,
            score=chosen.get("score"),
        ).model_copy(update={"candidates": candidates})
        conn.execute(
            ic.update()
            .where(ic.c.id == row.id)
            .values(
                state=corr.state,
                gateway_connection_id=corr.gateway_connection_id,
                score=corr.score,
                basis=corr.basis,
                note=corr.note,
                updated_utc=now,
            )
        )
        # Same lock and link as the correlator's match, so nexus-flows never misses it.
        db.lock_connection(conn, gateway_connection_id)
        linked = db.link_alerts(conn, gateway_connection_id, inc.incident_id)
        event = {
            "type": "incident.updated",
            "id": inc.incident_id,
            "payload_summary": {
                "pinned": connection_id,
                "gateway_connection_id": gateway_connection_id,
                "alerts_linked": linked,
            },
        }
        conn.execute(select(func.pg_notify(NOTIFY_EVENT, json.dumps(event))))
    log.info(
        "correlation pinned",
        extra={
            "fields": {
                "endpoint_id": inc.endpoint_id,
                "incident_id": inc.incident_id,
                "incident_version": inc.incident_version,
                "connection_id": connection_id,
                "gateway_connection_id": gateway_connection_id,
                "requested_by": who,
                "analyst_id": analyst_id,
                "alerts_linked": linked,
            }
        },
    )
    return corr.model_dump(exclude_none=True)


def assemble_view(conn: Any, incident_id: str) -> dict[str, Any] | None:
    """Build the ServerIncidentView: the stored document verbatim plus the server block."""
    inc = conn.execute(
        select(db.incidents).where(db.incidents.c.incident_id == incident_id)
    ).first()
    if inc is None:
        return None

    ic = db.incident_correlations
    corr_rows = conn.execute(
        select(ic)
        .where(
            (ic.c.endpoint_id == inc.endpoint_id)
            & (ic.c.incident_id == inc.incident_id)
            & (ic.c.incident_version == inc.incident_version)
        )
        .order_by(ic.c.id)
    ).all()
    correlations = [
        _clean(
            {
                "connection_id": r.connection_id,
                "state": r.state,
                "gateway_connection_id": r.gateway_connection_id,
                "score": r.score,
                "candidates": r.candidates if r.candidates is not None else [],
                "basis": r.basis,
                "note": r.note,
                "updated_utc": _ts(r.updated_utc),
            }
        )
        for r in corr_rows
    ]
    offsets = [
        r.clock_offset_applied_ms
        for r in corr_rows
        if r.clock_offset_applied_ms is not None
    ]

    network_evidence = []
    matched_ids = list(
        dict.fromkeys(
            r.gateway_connection_id
            for r in corr_rows
            if r.state == "matched" and r.gateway_connection_id
        )
    )
    for gw_id in matched_ids:
        gw = conn.execute(
            select(db.gateway_connections).where(
                db.gateway_connections.c.gateway_connection_id == gw_id
            )
        ).first()
        if gw is None:
            continue
        flows = conn.execute(
            select(db.gateway_flows)
            .where(db.gateway_flows.c.gateway_connection_id == gw_id)
            .order_by(db.gateway_flows.c.first_seen_utc, db.gateway_flows.c.flow_id)
        ).all()
        network_evidence.append(
            {
                "gateway_connection": _gateway_connection(
                    gw, [f.flow_id for f in flows]
                ),
                "flows": [_flow(f) for f in flows],
            }
        )

    rc = db.response_commands
    history = response_history(
        conn, rc.c.incident_id == incident_id, [rc.c.created_utc, rc.c.command_id]
    )

    alert_ids = list(
        conn.execute(
            select(db.network_alerts.c.alert_id)
            .where(db.network_alerts.c.incident_id == incident_id)
            .order_by(db.network_alerts.c.alert_id)
        ).scalars()
    )

    server: dict[str, Any] = {"received_at_utc": _ts(inc.received_at_utc)}
    if offsets:
        server["clock_offset_applied_ms"] = offsets[0]
    server.update(
        {
            "correlations": correlations,
            "network_evidence": network_evidence,
            "enrichment": _enrichment(conn, inc),
            "response_history": history,
            "network_alert_ids": alert_ids,
        }
    )
    return {"incident": inc.document, "server": server}
