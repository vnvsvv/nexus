"""The transport. A5-1 ``Deliverer`` sends the stored bytes of each due outbox row and records the outcome in the store.
A5-2 ``build_client`` is the HTTPS client (certificate and hostname verification, no redirects, no environment proxies) and
``HeartbeatSender`` reports health every 30 s and samples the clock offset. The two senders share no state: a heartbeat
failure never delays or pauses delivery, and delivery never suppresses the heartbeat.

    POST {base_url}/incidents      body = the stored bytes, verbatim      Authorization: Bearer <token>

``base_url`` is the API base as in ``NEXUS_SERVER_URL`` (for example ``https://nexus-server:8443/api/v1``). Redirects are not
followed. Delivery is at-least-once and idempotent by the server's upsert; ``stale`` and ``duplicate`` complete the protocol
for a row, and prove nothing about what the server stores.

Classification (``last_code`` and every log field come from this fixed vocabulary only: ``http_<status>``, ``timeout``,
``connect_error``, ``dns_error``, ``tls_error``, ``bad_body``; never an exception text, a URL, a body or the token):

    200 naming the same incident_id and version        delivered (stored|duplicate|stale)
    200 with another shape or another id/version       transient ``bad_body`` (does not count toward the 5xx streak)
    400, other 4xx except 408/425/429                  permanent rejection of this row (bytes kept, later versions go on)
    401, 403, TLS failure                              global pause of 60 s; no attempt is consumed (a configuration problem)
    408/425/429                                        transient, ``Retry-After`` honoured up to 60 s
    5xx                                                transient, counts toward the row's poison streak (store.py)
    timeout, connection, DNS error                     transient outage evidence: the rest of the tick is skipped, no streak change
    anything else (1xx, 3xx, other 2xx)                transient ``http_<status>``
"""
from __future__ import annotations

import hashlib
import json
import logging
import random
import socket
import ssl
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
from nexus_contracts import Heartbeat

from .clock import ClockOffset
from .config import AgentConfig, ConfigError
from .graph import format_utc, parse_utc
from .store import QUARANTINED, SERVER_STATUSES, IncidentStore, OutboxRow, StoreError
from .telemetry import HealthReport

log = logging.getLogger(__name__)

PAUSE_MS = 60_000
BACKOFF_CAP_S = 60.0
TIMEOUT = httpx.Timeout(10.0, connect=3.0)
HEARTBEAT_PERIOD_S = 30.0
HEARTBEAT_TIMEOUT = httpx.Timeout(5.0, connect=3.0)
AGENT_VERSION = "0.1.0"
_SEVERITY = {"ok": 0, "degraded": 1, "down": 2}


def build_client(config: AgentConfig) -> httpx.Client:
    """The client for delivery and heartbeat. ``NEXUS_CA_BUNDLE`` replaces the system trust store; there is no way to turn
    verification off. ``trust_env=False``: no proxy or certificate variable of the host can redirect the token."""
    try:
        context = ssl.create_default_context(cafile=str(config.ca_bundle) if config.ca_bundle else None)
    except (OSError, ssl.SSLError):
        raise ConfigError("NEXUS_CA_BUNDLE is not a usable PEM certificate file") from None
    return httpx.Client(verify=context, timeout=TIMEOUT, follow_redirects=False, trust_env=False)


@dataclass(frozen=True)
class DeliveryResult:
    attempted: int = 0
    stored: int = 0
    duplicate: int = 0
    stale: int = 0
    rejected: int = 0                # permanent rejections
    transient: int = 0               # every transient outcome (5xx, 429, bad_body, timeout, connect, ...)
    bad_body: int = 0
    quarantined: int = 0             # rows that met the poison-row criterion in this tick
    store_errors: int = 0            # the outcome could not be recorded: the row stays pending and is sent again
    paused: bool = False             # a global pause is active (401/403/TLS), now or begun in this tick
    outage: bool = False             # the tick ended on a timeout or connection failure

    @property
    def delivered(self) -> int:
        return self.stored + self.duplicate + self.stale


class Deliverer:
    def __init__(self, store: IncidentStore, client: httpx.Client, base_url: str, token: str, *,
                 clock_ms: Callable[[], int] | None = None, rng: random.Random | None = None, max_per_tick: int = 50) -> None:
        if not isinstance(base_url, str) or not base_url.startswith(("http://", "https://")):
            raise ValueError("base_url must be an http(s) URL")
        if not token or not isinstance(token, str):
            raise ValueError("a bearer token is required")
        if max_per_tick < 1:
            raise ValueError("max_per_tick must be at least 1")
        self.store = store
        self._client = client
        self._url = base_url.rstrip("/") + "/incidents"
        self._token = token                                      # only ever put in the Authorization header
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self._rng = rng or random.Random()
        self._max_per_tick = max_per_tick
        self._paused_until = 0
        self.totals: dict[str, int] = {}

    def __repr__(self) -> str:
        return f"Deliverer(url={self._url!r})"                   # never the token

    @property
    def paused_until_ms(self) -> int:
        return self._paused_until

    # ------------------------------------------------------------------ one round
    def tick(self) -> DeliveryResult:
        """Send what is due, FIFO per incident. Never raises for delivery or store failures."""
        n = {"attempted": 0, "stored": 0, "duplicate": 0, "stale": 0, "rejected": 0, "transient": 0, "bad_body": 0,
             "quarantined": 0, "store_errors": 0}
        paused = outage = False
        if self._clock_ms() < self._paused_until:
            return DeliveryResult(paused=True)
        attempted: set[tuple[str, int]] = set()
        budget = self._max_per_tick
        stop = False
        while budget > 0 and not stop:
            try:
                rows = self.store.due(self._clock_ms(), min(budget, 20))
            except StoreError:
                n["store_errors"] += 1
                break
            if not rows or any(row.key in attempted for row in rows):    # a row retried at once would loop: next tick
                break
            for row in rows:
                budget -= 1
                attempted.add(row.key)
                n["attempted"] += 1
                verdict = self._send(row, n)
                if verdict == "pause":
                    paused, stop = True, True
                elif verdict == "outage":
                    outage, stop = True, True
                elif verdict == "store":
                    stop = True
                if stop:
                    break
        for name, value in n.items():
            self.totals[name] = self.totals.get(name, 0) + value
        return DeliveryResult(**n, paused=paused, outage=outage)

    # ------------------------------------------------------------------ one row
    def _send(self, row: OutboxRow, n: dict[str, int]) -> str:
        """'ok' | 'pause' | 'outage' | 'store' (stop the tick) - the row's outcome has been recorded when it returns."""
        try:
            response = self._client.post(self._url, content=row.document, timeout=TIMEOUT, follow_redirects=False,
                                         headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"})
        except httpx.HTTPError as exc:
            code = _transport_code(exc)
            if code == "tls_error":
                return self._pause(code)
            log.warning("incident delivery failed: code=%s", code)
            n["transient"] += 1
            return self._failure(row, code, None, 0.0, n)            # status None: "outage", or "store" if it could not be recorded
        status = response.status_code
        try:
            if status == 200:
                return self._answered(row, response, n)
            if status in (401, 403):
                return self._pause(f"http_{status}")
            if status in (408, 425, 429):
                n["transient"] += 1
                return self._failure(row, f"http_{status}", status, _retry_after(response), n)
            if 500 <= status <= 599:
                n["transient"] += 1
                return self._failure(row, f"http_{status}", status, 0.0, n)
            if 400 <= status < 500:
                code = f"http_{status}"
                if status == 400:
                    code += ":" + hashlib.sha256(response.content).hexdigest()[:12]   # to find it in the server log; no text
                return self._rejected(row, code, status, n)
            n["transient"] += 1
            return self._failure(row, f"http_{status}", status, 0.0, n)
        except StoreError:
            n["store_errors"] += 1
            log.error("incident delivery: the outcome could not be recorded; the row stays pending")
            return "store"

    def _answered(self, row: OutboxRow, response: httpx.Response, n: dict[str, int]) -> str:
        try:
            body = response.json()
        except ValueError:
            body = None
        version = body.get("incident_version") if isinstance(body, dict) else None
        if (isinstance(body, dict) and body.get("status") in SERVER_STATUSES and body.get("incident_id") == row.incident_id
                and type(version) is int and version == row.version):
            self.store.record_delivered(row, body["status"])
            n[body["status"]] += 1
            return "ok"
        n["transient"] += 1
        n["bad_body"] += 1
        log.warning("incident delivery failed: code=bad_body")
        return self._failure(row, "bad_body", 200, 0.0, n)

    def _failure(self, row: OutboxRow, code: str, status: int | None, retry_after_s: float, n: dict[str, int]) -> str:
        cap = min(BACKOFF_CAP_S, 2.0 ** min(row.attempts, 6))              # 1 s doubling to 60 s, full jitter
        delay = min(retry_after_s, BACKOFF_CAP_S) if retry_after_s > 0 else cap * self._rng.random()
        try:
            outcome = self.store.record_attempt_failure(row, code=code, status=status,
                                                        retry_at_ms=self._clock_ms() + int(delay * 1000))
        except StoreError:
            n["store_errors"] += 1
            log.error("incident delivery: the outcome could not be recorded; the row stays pending")
            return "store"
        if outcome == QUARANTINED:
            n["quarantined"] += 1
        if status is None:
            return "outage"
        return "ok"

    def _rejected(self, row: OutboxRow, code: str, status: int, n: dict[str, int]) -> str:
        self.store.record_permanent_rejection(row, code=code, status=status)
        n["rejected"] += 1
        log.error("incident delivery: the server permanently rejected a version: code=%s", code.split(":")[0])
        return "ok"

    def _pause(self, code: str) -> str:
        self._paused_until = self._clock_ms() + PAUSE_MS
        log.error("incident delivery paused for 60 s: code=%s", code)
        return "pause"


def _retry_after(response: httpx.Response) -> float:
    try:
        value = float(response.headers.get("Retry-After", ""))
    except ValueError:
        return 0.0                                                   # an HTTP-date or garbage: use the backoff
    return value if value > 0 else 0.0


def _transport_code(exc: BaseException) -> str:
    chain: list[BaseException] = []
    current: BaseException | None = exc
    while current is not None and len(chain) < 8:
        chain.append(current)
        current = current.__cause__ or current.__context__
    if any(isinstance(e, ssl.SSLError) for e in chain):
        return "tls_error"
    if any(isinstance(e, socket.gaierror) for e in chain):
        return "dns_error"
    if isinstance(exc, httpx.TimeoutException):
        return "timeout"
    return "connect_error"


# ====================================================================== A5-2 heartbeat
@dataclass(frozen=True)
class HeartbeatResult:
    sent: bool = False               # a request was made (False: not due, or the document could not be built)
    ok: bool = False                 # 200 with a readable server time
    code: str | None = None          # the failure, from the delivery vocabulary (plus "invalid")
    sampled: bool = False            # the round trip was accepted as a clock sample


class HeartbeatSender:
    """``tick()`` often (about once a second); it sends every 30 s. It never raises, never retries early, and touches no
    delivery state. ``clock_offset_ms`` comes from EARLIER round trips and is omitted while there is none."""

    def __init__(self, client: httpx.Client, config: AgentConfig, *, health: Callable[[], HealthReport],
                 offset: ClockOffset | None = None, ip_addresses: Callable[[], Sequence[str]] = tuple,
                 agent_version: str = AGENT_VERSION, monotonic: Callable[[], float] | None = None) -> None:
        self._client = client
        self._url = f"{config.server_url.rstrip('/')}/endpoints/{config.endpoint_id}/heartbeat"
        self._token = config.token                                   # only ever put in the Authorization header
        self._endpoint_id = config.endpoint_id
        self._os = config.os_name
        self._dry_run = config.dry_run
        self._health = health
        self._ip_addresses = ip_addresses
        self._agent_version = agent_version
        self._monotonic = monotonic or time.monotonic
        self.offset = offset or ClockOffset()
        self._sent_at: float | None = None
        self._failing: str | None = None
        self._sensor: tuple[str, float | None, int | None] = ("ok", None, None)

    def __repr__(self) -> str:
        return f"HeartbeatSender(url={self._url!r})"                 # never the token

    def set_sensor(self, *, sensor_status: str = "ok", events_per_minute: float | None = None,
                   dropped_events: int | None = None) -> None:
        """What the adapter knows. The reported status is the worse of this and the pipeline's."""
        if sensor_status not in _SEVERITY:
            raise ValueError("sensor_status must be ok, degraded or down")
        self._sensor = (sensor_status, events_per_minute, dropped_events)

    def tick(self) -> HeartbeatResult:
        self.offset.value()                                          # every tick: step detection and expiry
        now = self._monotonic()
        if self._sent_at is not None and now - self._sent_at < HEARTBEAT_PERIOD_S:
            return HeartbeatResult()
        self._sent_at = now
        try:
            report = self._health()
            status, rate, dropped = self._sensor
            sent = self.offset.probe()
            body = Heartbeat(
                endpoint_id=self._endpoint_id, os=self._os, agent_version=self._agent_version,
                sent_at_utc=format_utc(datetime.fromtimestamp(sent.wall_ms / 1000.0, tz=timezone.utc)),
                ip_addresses=list(self._ip_addresses()), clock_offset_ms=self.offset.value(),
                sensor_status=max(status, report.sensor_status, key=_SEVERITY.__getitem__),
                events_per_minute=rate, dropped_events=dropped, outbox_depth=report.outbox_depth, dry_run=self._dry_run)
            content = json.dumps(body.model_dump(exclude_none=True), allow_nan=False).encode("utf-8")
        except Exception as exc:  # noqa: BLE001 - a broken input must not stop the loop that also delivers
            return self._failed("invalid", sent=False, detail=type(exc).__name__)
        sent = self.offset.probe()                                   # t0: as close to the send as possible
        try:
            response = self._client.post(self._url, content=content, timeout=HEARTBEAT_TIMEOUT, follow_redirects=False,
                                         headers={"Authorization": f"Bearer {self._token}", "Content-Type": "application/json"})
        except httpx.HTTPError as exc:
            return self._failed(_transport_code(exc))
        if response.status_code != 200:
            return self._failed(f"http_{response.status_code}")
        try:
            server_ms = parse_utc(response.json()["server_time_utc"]).timestamp() * 1000.0
        except (ValueError, KeyError, TypeError, AttributeError):
            return self._failed("bad_body")
        sampled = self.offset.add(sent, server_ms)
        if self._failing is not None:
            log.info("heartbeat recovered")
            self._failing = None
        return HeartbeatResult(sent=True, ok=True, sampled=sampled)

    def _failed(self, code: str, *, sent: bool = True, detail: str = "") -> HeartbeatResult:
        if code != self._failing:                                    # on change only: it repeats every 30 s
            log.warning("heartbeat failed: code=%s %s", code, detail)
            self._failing = code
        return HeartbeatResult(sent=sent, code=code)
