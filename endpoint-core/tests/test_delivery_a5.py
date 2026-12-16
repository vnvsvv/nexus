"""A5-1 Deliverer: classification, FIFO per incident without coalescing, backoff, outage versus poison row, rejection, global
pause, quarantine recovery (T2 bytes sent, T3, T4 crash points, T5, T6, T7).

Harnesses: U = ``httpx.MockTransport`` (no network, every timing is injected), S = a loopback stdlib ``http.server`` fault stub
(real sockets, still no outside network), M = the repository's ``tools/mock_server.py`` (validates incidents against the schema)
behind a Starlette TestClient. Documents are real builder versions where the server validates them (M) and SYNTHETIC
(``fake_version``) where only the transport is under test (U, S). Nothing here is a live or Gate G1 validation."""
from __future__ import annotations

import hashlib
import json
import logging
import ssl

import httpx
import pytest
from a5_support import (ENDPOINT, MOCK_BASE, MOCK_TOKEN, Clock, FaultStub, advance_to_closed, answer, fake_version, incident_id,
                        load_mock_server, mock_client, mock_transport_client, real_pipe)
from nexus_endpoint_core import transport
from nexus_endpoint_core.publisher import Publisher
from nexus_endpoint_core.store import POISON_STREAK, IncidentStore, StoreError
from nexus_endpoint_core.transport import Deliverer
from test_incident_a4a import shipped  # noqa: F401 (fixture)

TOKEN = "tok-SECRET-0123"
BASE = "https://server.invalid/api/v1"


class ConstRng:
    def __init__(self, value: float = 1.0) -> None:
        self.value = value

    def random(self) -> float:
        return self.value


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    with IncidentStore.open(tmp_path / "nexus.db", endpoint_id=ENDPOINT, clock_ms=clock) as opened:
        yield opened


@pytest.fixture(scope="module")
def mock():
    return load_mock_server()


def make(store, client, clock, *, base=BASE, token=TOKEN, rng=None, **kw) -> Deliverer:
    return Deliverer(store, client, base, token, clock_ms=clock, rng=rng or ConstRng(1.0), **kw)


def queue(store, *versions):
    for v in versions:
        store.persist([v])
    store.resolve(versions)


def info(store, n: int, version: int = 1) -> dict:
    cols = ("state", "attempts", "streak_5xx", "last_status", "last_code", "server_status", "next_attempt_ms")
    row = store._conn.execute(f"SELECT {', '.join(cols)} FROM incident_version WHERE incident_id=? AND version=?",
                              (incident_id(n), version)).fetchone()
    return dict(zip(cols, row))


class Scripted:
    """A MockTransport handler: per (incident_id, version) a queue of actions, then ``default``. Records every request."""

    def __init__(self, default="stored") -> None:
        self.default, self.script, self.calls, self.bodies, self.auth = default, {}, [], [], []

    def on(self, n: int, version: int, *actions):
        self.script.setdefault((incident_id(n), version), []).extend(actions)
        return self

    def __call__(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        key = (body["incident_id"], body["incident_version"])
        self.calls.append(key)
        self.bodies.append(request.content)
        self.auth.append(request.headers.get("Authorization"))
        queue_ = self.script.get(key)
        action = queue_.pop(0) if queue_ else self.default
        if isinstance(action, BaseException):
            raise action
        if isinstance(action, httpx.Response):
            return action
        if isinstance(action, str):
            return answer(request, action)
        return httpx.Response(action, json={"error": "synthetic"})

    def keys(self, n: int):
        return [c for c in self.calls if c[0] == incident_id(n)]


def run(deliverer: Deliverer, clock: Clock, ticks: int, step: float = 61.0):
    results = []
    for _ in range(ticks):
        results.append(deliverer.tick())
        clock.advance(step)
    return results


def no_unsent_row_is_delivered(store: IncidentStore, script: Scripted) -> None:
    delivered = {(r[0], r[1]) for r in store._conn.execute("SELECT incident_id, version FROM incident_version WHERE state='delivered'")}
    assert delivered <= set(script.calls)


# ================================================================== T2: the bytes that are sent
def test_every_retry_and_a_restart_send_exactly_the_frozen_bytes(tmp_path, clock, shipped):  # noqa: F811
    path = tmp_path / "nexus.db"
    with IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock) as first:
        pipe = real_pipe(shipped, first)
        (frozen,) = pipe.builder.flush()
        assert Publisher(pipe.builder, first).publish().acked == 1
        script = Scripted()
        script.script[(frozen.incident_id, frozen.version)] = [503, httpx.ReadTimeout("slow"), 429]
        client = mock_transport_client(script)
        deliverer = make(first, client, clock)
        run(deliverer, clock, 3)                                               # three failed attempts, each a re-send
    with IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock) as second:          # a restart
        run(make(second, mock_transport_client(script), clock), clock, 1)
        assert second.stats().delivered == 1
    assert script.bodies == [frozen.document] * 4                              # every send, before and after the restart, verbatim


def test_the_deliverer_sends_the_token_only_in_the_header_and_never_shows_it(store, clock):
    queue(store, fake_version(incident_id(1), 1))
    script = Scripted()
    deliverer = make(store, mock_transport_client(script), clock)
    deliverer.tick()
    assert script.auth == [f"Bearer {TOKEN}"] and TOKEN not in repr(deliverer) and TOKEN not in str(vars(deliverer).get("_url"))
    with pytest.raises(ValueError):
        make(store, mock_transport_client(script), clock, token="")
    with pytest.raises(ValueError):
        make(store, mock_transport_client(script), clock, base="ftp://x")


# ================================================================== T3: FIFO per incident, no coalescing
def test_three_versions_of_one_incident_are_three_rows_sent_in_order_in_one_tick(store, clock):
    queue(store, *(fake_version(incident_id(1), v, status="closed" if v == 3 else "open") for v in (1, 2, 3)))
    assert store.stats().rows == 3                                             # no coalescing, no superseding
    script = Scripted()
    result = make(store, mock_transport_client(script), clock).tick()
    assert script.calls == [(incident_id(1), 1), (incident_id(1), 2), (incident_id(1), 3)] and result.stored == 3
    no_unsent_row_is_delivered(store, script)


def test_a_transiently_failing_earlier_version_blocks_its_later_versions_but_not_other_incidents(store, clock):
    queue(store, fake_version(incident_id(1), 1), fake_version(incident_id(1), 2), fake_version(incident_id(1), 3),
          fake_version(incident_id(2), 1))
    script = Scripted().on(1, 1, 503, 503)
    deliverer = make(store, mock_transport_client(script), clock)
    deliverer.tick()
    assert script.calls == [(incident_id(1), 1), (incident_id(2), 1)]          # v2 and v3 were not even attempted
    assert info(store, 1, 2)["state"] == info(store, 1, 3)["state"] == "pending" and info(store, 2)["state"] == "delivered"
    clock.advance(0.5)
    deliverer.tick()
    assert script.calls == [(incident_id(1), 1), (incident_id(2), 1)]          # still backing off: nothing is due
    clock.advance(70)
    deliverer.tick()                                                           # v1 fails again (503), still blocks
    clock.advance(70)
    deliverer.tick()                                                           # v1 succeeds, then v2 and v3 in order
    assert script.keys(1) == [(incident_id(1), v) for v in (1, 1, 1, 2, 3)]
    no_unsent_row_is_delivered(store, script)
    assert store.stats().delivered == 4


def test_a_rejected_or_quarantined_earlier_version_does_not_block_later_versions(store, clock):
    queue(store, *(fake_version(incident_id(1), v) for v in (1, 2)), *(fake_version(incident_id(2), v) for v in (1, 2)))
    store._conn.execute("UPDATE incident_version SET state='quarantined' WHERE incident_id=? AND version=1", (incident_id(2),))
    script = Scripted().on(1, 1, 400)
    result = make(store, mock_transport_client(script), clock).tick()
    assert (result.rejected, result.stored) == (1, 2)
    assert info(store, 1, 1)["state"] == "rejected" and info(store, 1, 2)["state"] == "delivered"
    assert info(store, 2, 1)["state"] == "quarantined" and info(store, 2, 2)["state"] == "delivered"
    assert (incident_id(2), 1) not in script.calls
    no_unsent_row_is_delivered(store, script)


def test_fifo_over_real_sockets_with_an_error_an_abrupt_close_and_a_server_that_recovers(store, clock):
    queue(store, *(fake_version(incident_id(1), v) for v in (1, 2)), fake_version(incident_id(2), 1))

    def script(iid, version, call):
        if (iid, version) == (incident_id(1), 1):
            return {1: 500, 2: "close"}.get(call, "stored")
        return "stored"

    with FaultStub(script) as stub:
        deliverer = make(store, httpx.Client(), clock, base=stub.base_url)
        first = deliverer.tick()                                               # 1/v1 -> 500; 2/v1 delivered
        clock.advance(70)
        second = deliverer.tick()                                              # 1/v1 -> the server closes the connection
        clock.advance(70)
        third = deliverer.tick()                                               # 1/v1 delivered, then 1/v2
    assert (first.transient, first.stored) == (1, 1) and second.outage and third.stored == 2
    sent = [(r[0], r[1]) for r in stub.requests]
    assert sent == [(incident_id(1), 1), (incident_id(2), 1), (incident_id(1), 1), (incident_id(1), 1), (incident_id(1), 2)]
    assert store.stats().delivered == 3 and all(r[3] == f"Bearer {TOKEN}" for r in stub.requests)


def test_a_slow_server_is_a_timeout_not_a_hang(store, clock, monkeypatch):
    monkeypatch.setattr(transport, "TIMEOUT", httpx.Timeout(0.3, connect=1.0))
    queue(store, fake_version(incident_id(1), 1))
    with FaultStub(lambda iid, v, call: ("sleep", 1.5) if call == 1 else "stored") as stub:
        deliverer = make(store, httpx.Client(), clock, base=stub.base_url)
        result = deliverer.tick()
        assert result.outage and info(store, 1)["last_code"] == "timeout" and info(store, 1)["streak_5xx"] == 0
        clock.advance(70)
        assert deliverer.tick().stored == 1


# ================================================================== T5: duplicate, stale and bad bodies
def test_stale_and_duplicate_complete_the_protocol_are_counted_apart_and_the_bytes_stay_local(tmp_path, clock, shipped, mock):  # noqa: F811
    first_dir, second_dir = tmp_path / "a", tmp_path / "b"
    with IncidentStore.open(first_dir / "n.db", endpoint_id=ENDPOINT, clock_ms=clock) as one:
        pipe = real_pipe(shipped, one)
        publisher = Publisher(pipe.builder, one)
        frozen = list(pipe.builder.flush())
        publisher.publish()
        advance_to_closed(pipe)
        frozen += list(pipe.builder.flush())
        publisher.publish()
        assert [(p.version, p.status) for p in frozen] == [(1, "open"), (2, "closed")]
        client = mock_client(mock)
        assert make(one, client, clock, base=MOCK_BASE, token=MOCK_TOKEN).tick().stored == 2     # the server keeps only v2
    with IncidentStore.open(second_dir / "n.db", endpoint_id=ENDPOINT, clock_ms=clock) as two:    # the same versions, resubmitted
        two.persist(frozen)
        two.resolve(frozen)
        result = make(two, client, clock, base=MOCK_BASE, token=MOCK_TOKEN).tick()
        assert (result.stale, result.duplicate, result.stored) == (1, 1, 0)
        assert two.stats().acked_stale == 1 and two.stats().delivered == 2
        row = two._conn.execute("SELECT document, server_status FROM incident_version WHERE version=1").fetchone()
        assert bytes(row[0]) == frozen[0].document and row[1] == "stale"       # historical bytes remain available after "stale"
    (stored,) = mock.STATE["incidents"].values()
    assert stored["incident"]["incident_version"] == 2


@pytest.mark.parametrize("reply", [
    lambda r: answer(r, "stored", incident_id="somebody-else:INC-1"),
    lambda r: answer(r, "stored", incident_version=99),
    lambda r: answer(r, "stored", incident_version="1"),
    lambda r: answer(r, "stored", incident_version=True),
    lambda r: answer(r, "weird"),
    lambda r: httpx.Response(200, json=["stored"]),
    lambda r: httpx.Response(200, json={"status": "stored"}),
    lambda r: httpx.Response(200, content=b"<html>proxy login</html>"),
    lambda r: httpx.Response(200, content=b"")], ids=range(9))
def test_a_200_that_does_not_name_this_exact_version_is_a_transient_bad_body_and_never_delivered(store, clock, reply):
    queue(store, fake_version(incident_id(1), 1))
    deliverer = make(store, mock_transport_client(reply), clock)
    result = deliverer.tick()
    assert (result.bad_body, result.transient, result.delivered) == (1, 1, 0)
    assert info(store, 1) | {"next_attempt_ms": 0} == {"state": "pending", "attempts": 1, "streak_5xx": 0, "last_status": 200,
                                                        "last_code": "bad_body", "server_status": None, "next_attempt_ms": 0}


# ================================================================== T6: outage versus poison row
def five_rows(store):
    queue(store, *(fake_version(incident_id(n), 1) for n in range(1, 6)))


def test_a_long_outage_of_every_kind_quarantines_nothing_and_everything_is_delivered_after_recovery(store, clock):
    five_rows(store)
    mode = {"now": 503}

    def handler(request):
        if mode["now"] == "refused":
            raise httpx.ConnectError("connection refused")
        if mode["now"] == "timeout":
            raise httpx.ReadTimeout("timed out")
        if mode["now"] == "ok":
            return answer(request)
        return httpx.Response(mode["now"])

    deliverer = make(store, mock_transport_client(handler), clock)
    for phase, ticks in ((503, 130), ("refused", 40), ("timeout", 40), (500, 130), (502, 70)):
        mode["now"] = phase
        results = run(deliverer, clock, ticks)
        assert not any(r.quarantined for r in results)
    clock.advance(7 * 24 * 3600)                                               # a week later: no TTL, nothing expires
    assert store.stats().pending == 5 and store.stats().quarantined == 0 and store.stats().suspect_rows == 5
    mode["now"] = "ok"
    run(deliverer, clock, 2)
    assert store.stats().delivered == 5 and store.stats().pending == 0


def test_a_poison_row_is_quarantined_after_exactly_30_consecutive_5xx_when_other_rows_were_delivered(store, clock):
    five_rows(store)
    script = Scripted().on(1, 1, *([500] * 200))
    deliverer = make(store, mock_transport_client(script), clock)
    for tick in range(1, POISON_STREAK + 1):
        result = deliverer.tick()
        clock.advance(61)
        expected = "quarantined" if tick == POISON_STREAK else "pending"
        assert info(store, 1)["state"] == expected, tick
        assert result.quarantined == (1 if tick == POISON_STREAK else 0)
    assert len(script.keys(1)) == 30 and info(store, 1)["streak_5xx"] == 30
    assert all(len(script.keys(n)) == 1 for n in (2, 3, 4, 5))                  # the witnesses were delivered once each
    assert store.stats().quarantined == 1 and store.stats().delivered == 4
    assert bytes(store._conn.execute("SELECT document FROM incident_version WHERE incident_id=?",
                                     (incident_id(1),)).fetchone()[0]) == fake_version(incident_id(1), 1).document


def test_two_witnesses_are_not_enough_and_the_third_one_completes_the_criterion(store, clock):
    queue(store, *(fake_version(incident_id(n), 1) for n in (1, 2, 3)))
    script = Scripted().on(1, 1, *([500] * 200))
    deliverer = make(store, mock_transport_client(script), clock)
    run(deliverer, clock, 45)
    assert info(store, 1)["state"] == "pending" and info(store, 1)["streak_5xx"] == 45 and store.stats().suspect_rows == 1
    queue(store, fake_version(incident_id(4), 1))                              # the third other row
    result = deliverer.tick()
    assert result.stored == 1 and info(store, 1)["state"] == "pending"         # the failure was recorded before the witness
    clock.advance(61)
    assert deliverer.tick().quarantined == 1 and info(store, 1)["state"] == "quarantined"


def test_a_non_5xx_answer_resets_the_streak_and_timeouts_neither_count_nor_reset(store, clock):
    five_rows(store)
    script = Scripted().on(1, 1, *([500] * 29), 429)
    deliverer = make(store, mock_transport_client(script), clock)
    run(deliverer, clock, 30)
    assert info(store, 1)["state"] == "pending" and info(store, 1)["streak_5xx"] == 0 and info(store, 1)["last_status"] == 429
    queue(store, *(fake_version(incident_id(n), 1) for n in (6, 7, 8)))        # witnesses that arrive AFTER the new streak starts
    script.on(1, 1, *([500] * 100))
    run(deliverer, clock, 29)
    assert info(store, 1)["state"] == "pending" and info(store, 1)["streak_5xx"] == 29      # 58 in total, but only 29 in a row
    deliverer.tick()
    assert info(store, 1)["state"] == "quarantined"

    store2_rows = [fake_version(incident_id(n), 1) for n in range(11, 16)]
    queue(store, *store2_rows)
    script2 = Scripted().on(11, 1, *([500] * 20), *([httpx.ReadTimeout("slow")] * 5), *([500] * 10))
    other = make(store, mock_transport_client(script2), clock)
    run(other, clock, 20)
    assert info(store, 11)["streak_5xx"] == 20
    run(other, clock, 5)                                                       # five timeouts: neither counted nor reset
    assert info(store, 11)["streak_5xx"] == 20 and info(store, 11)["attempts"] == 25 and info(store, 11)["last_status"] is None
    run(other, clock, 9)
    assert info(store, 11)["state"] == "pending" and info(store, 11)["streak_5xx"] == 29
    other.tick()
    assert info(store, 11)["state"] == "quarantined"


def test_a_lone_failing_row_stays_pending_counts_as_suspect_and_blocks_only_its_own_incident(store, clock):
    queue(store, fake_version(incident_id(1), 1), fake_version(incident_id(1), 2))
    script = Scripted().on(1, 1, *([500] * 300))
    deliverer = make(store, mock_transport_client(script), clock)
    run(deliverer, clock, 100, step=61)
    assert info(store, 1)["state"] == "pending" and info(store, 1)["attempts"] == 100 and store.stats().suspect_rows == 1
    assert script.calls == [(incident_id(1), 1)] * 100                         # v2 waits behind it, never attempted
    assert info(store, 1, 2)["state"] == "pending"


def test_a_quarantined_row_keeps_its_bytes_and_requeue_returns_it_to_pending_and_it_delivers(tmp_path, store, clock):
    five_rows(store)
    script = Scripted().on(1, 1, *([500] * 30))
    deliverer = make(store, mock_transport_client(script), clock)
    run(deliverer, clock, 30)
    assert info(store, 1)["state"] == "quarantined" and info(store, 1)["attempts"] == 30
    assert store.due(clock() + 10**9, 10) == []                                # a quarantined row is never due
    assert store.requeue(incident_id(9), 1) == 0                               # unknown row: nothing
    assert store.requeue(incident_id(1), 1) == 1
    assert info(store, 1) | {"next_attempt_ms": 0} == {"state": "pending", "attempts": 30, "streak_5xx": 0, "last_status": 500,
                                                       "last_code": "http_500", "server_status": None, "next_attempt_ms": 0}
    deliverer.tick()                                                           # the server recovered (the script is exhausted)
    assert info(store, 1)["state"] == "delivered" and script.bodies[-1] == fake_version(incident_id(1), 1).document
    with pytest.raises(ValueError):
        store.requeue(version=1)


# ================================================================== T7: rejection, auth pause, quarantine recovery
def test_a_400_is_a_permanent_rejection_with_a_body_hash_prefix_and_no_body_text_and_other_rows_continue(store, clock, caplog):
    queue(store, *(fake_version(incident_id(n), 1) for n in (1, 2, 3)))
    body = b'{"error":"SECRET-BODY-TEXT: bad ip 10.0.0.1"}'
    script = Scripted().on(1, 1, httpx.Response(400, content=body)).on(2, 1, 404)
    with caplog.at_level(logging.DEBUG):
        result = make(store, mock_transport_client(script), clock).tick()
    assert (result.rejected, result.stored) == (2, 1)
    assert info(store, 1)["state"] == "rejected" and info(store, 1)["last_code"] == "http_400:" + hashlib.sha256(body).hexdigest()[:12]
    assert info(store, 2)["last_code"] == "http_404" and info(store, 3)["state"] == "delivered"
    assert "SECRET-BODY-TEXT" not in caplog.text and "10.0.0.1" not in caplog.text
    assert bytes(store._conn.execute("SELECT document FROM incident_version WHERE incident_id=?",
                                     (incident_id(1),)).fetchone()[0]) == fake_version(incident_id(1), 1).document    # bytes kept
    assert store.due(clock() + 10**9, 10) == []


@pytest.mark.parametrize("failure", [401, 403, "tls"])
def test_an_auth_or_tls_failure_pauses_everything_for_a_minute_and_consumes_no_attempt(store, clock, failure):
    queue(store, fake_version(incident_id(1), 1), fake_version(incident_id(2), 1))
    state = {"fail": True}
    cause = ssl.SSLCertVerificationError("certificate verify failed")

    def handler(request):
        if state["fail"]:
            if failure == "tls":
                error = httpx.ConnectError("tls handshake failed")
                error.__cause__ = cause
                raise error
            return httpx.Response(failure, json={"error": "unauthorized"})
        return answer(request)

    deliverer = make(store, mock_transport_client(handler), clock)
    first = deliverer.tick()
    assert first.paused and first.attempted == 1                              # the second row was not even tried
    for n in (1, 2):
        assert info(store, n)["attempts"] == 0 and info(store, n)["streak_5xx"] == 0 and info(store, n)["state"] == "pending"
    state["fail"] = False
    clock.advance(30)
    assert deliverer.tick() == type(first)(paused=True) and store.stats().delivered == 0       # still paused: no request at all
    clock.advance(31)
    resumed = deliverer.tick()
    assert (resumed.stored, resumed.paused) == (2, False)


def test_a_requeue_flag_at_open_returns_quarantined_rows_to_pending(tmp_path, clock):
    path = tmp_path / "nexus.db"
    with IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock) as first:
        queue(first, fake_version(incident_id(1), 1))
        first._conn.execute("UPDATE incident_version SET state='quarantined', streak_5xx=30")
    with IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock) as untouched:
        assert untouched.stats().quarantined == 1                              # no automatic requeue
    with IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock, requeue_quarantined=True) as flagged:
        assert (flagged.stats().quarantined, flagged.stats().pending) == (0, 1)
        assert make(flagged, mock_transport_client(Scripted()), clock).tick().stored == 1


def test_no_token_body_url_or_exception_text_reaches_the_logs_or_the_store(store, clock, caplog):
    queue(store, *(fake_version(incident_id(n), 1) for n in range(1, 8)))
    leaky = "https://user:hunter2@evil.example/api?token=" + TOKEN
    script = (Scripted()
              .on(1, 1, httpx.ConnectError(f"cannot connect to {leaky}"))
              .on(2, 1, httpx.ReadTimeout(f"read timed out {leaky}"))
              .on(3, 1, httpx.Response(500, content=leaky.encode()))
              .on(4, 1, httpx.Response(429, headers={"Retry-After": "7"}, content=leaky.encode()))
              .on(5, 1, httpx.Response(400, content=leaky.encode()))
              .on(6, 1, httpx.Response(200, content=leaky.encode())))
    with caplog.at_level(logging.DEBUG):
        deliverer = make(store, mock_transport_client(script), clock)
        run(deliverer, clock, 3)
    text = caplog.text + json.dumps(store._conn.execute(
        "SELECT incident_id, version, state, attempts, last_status, last_code, server_status FROM incident_version").fetchall())
    for secret in (TOKEN, "hunter2", "evil.example", "SECRET"):
        assert secret not in text
    codes = {r[0] for r in store._conn.execute("SELECT last_code FROM incident_version WHERE last_code IS NOT NULL")}
    assert codes <= {"connect_error", "timeout", "http_500", "http_429", "bad_body"} | {c for c in codes if c.startswith("http_400:")}


def test_redirects_are_not_followed(store, clock):
    queue(store, fake_version(incident_id(1), 1))
    seen = []

    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={"Location": "https://elsewhere.invalid/steal"})

    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)      # even a following client
    result = make(store, client, clock).tick()
    assert seen == [f"{BASE}/incidents"] and result.transient == 1 and info(store, 1)["last_code"] == "http_302"
    assert info(store, 1)["streak_5xx"] == 0


def test_backoff_doubles_from_one_second_to_a_sixty_second_cap_with_full_jitter_and_retry_after_is_capped(store, clock):
    queue(store, fake_version(incident_id(1), 1))
    script = Scripted().on(1, 1, *([503] * 9))
    deliverer = make(store, mock_transport_client(script), clock, rng=ConstRng(1.0))
    delays = []
    for _ in range(9):
        deliverer.tick()
        delays.append(info(store, 1)["next_attempt_ms"] - clock())
        clock.now = info(store, 1)["next_attempt_ms"]
    assert delays == [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000, 60000]

    half = make(store, mock_transport_client(Scripted().on(1, 1, 503)), clock, rng=ConstRng(0.5))
    store._conn.execute("UPDATE incident_version SET state='pending', attempts=3, next_attempt_ms=0")
    half.tick()
    assert info(store, 1)["next_attempt_ms"] - clock() == 4000                  # 2**3 s * 0.5

    for header, expected in (("5", 5000), ("3600", 60000), ("Wed, 21 Oct 2026 07:28:00 GMT", 1000)):
        store._conn.execute("UPDATE incident_version SET state='pending', attempts=0, next_attempt_ms=0")
        retry = make(store, mock_transport_client(Scripted().on(1, 1, httpx.Response(429, headers={"Retry-After": header}))), clock)
        retry.tick()
        assert info(store, 1)["next_attempt_ms"] - clock() == expected, header


def test_a_store_that_cannot_record_an_outcome_leaves_the_row_pending_and_the_tick_does_not_raise(store, clock):
    queue(store, fake_version(incident_id(1), 1), fake_version(incident_id(2), 1))
    script = Scripted()
    deliverer = make(store, mock_transport_client(script), clock)
    original = store.record_delivered
    store.record_delivered = lambda row, status: (_ for _ in ()).throw(StoreError("disk_full"))
    result = deliverer.tick()
    assert result.store_errors == 1 and result.attempted == 1 and store.stats().delivered == 0
    store.record_delivered = original
    result = deliverer.tick()
    assert result.stored == 2 and script.calls.count((incident_id(1), 1)) == 2      # at-least-once: sent again


def test_a_corrupt_row_is_never_sent(store, clock):
    good, bad = fake_version(incident_id(1), 1), fake_version(incident_id(2), 1)
    queue(store, good, bad)
    store._conn.execute("DROP TRIGGER immutable_version")                      # alter the stored bytes behind the store's back
    store._conn.execute("UPDATE incident_version SET document=? WHERE incident_id=?", (bad.document.replace(b"tag", b"tug"), bad.incident_id))
    script = Scripted()
    result = make(store, mock_transport_client(script), clock).tick()
    assert script.calls == [(good.incident_id, 1)] and result.stored == 1
    assert info(store, 2)["state"] == "corrupt" and store.stats().corrupt == 1


# ================================================================== T4: crash points against the schema-validating mock server
class Crash(BaseException):
    """The process dies here."""


@pytest.mark.parametrize("point", ["commit_before_ack", "ack_before_send", "send_before_record_delivered"])
def test_every_version_reaches_the_server_after_a_crash_and_none_is_lost_or_stored_twice(tmp_path, clock, shipped, mock, point):  # noqa: F811
    path = tmp_path / "nexus.db"
    client = mock_client(mock)
    statuses: list[str] = []
    store = IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock)
    try:
        pipe = real_pipe(shipped, store)
        publisher = Publisher(pipe.builder, store)
        frozen = list(pipe.builder.flush())
        if point == "commit_before_ack":
            store.persist(frozen)                                              # COMMIT done; the process dies before ack()
            assert pipe.builder.stats().versions_acked == 0
        else:
            assert publisher.publish().acked == 1
        if point == "send_before_record_delivered":
            store.record_delivered = lambda row, status: (_ for _ in ()).throw(Crash())    # the response arrives, then the process dies
            with pytest.raises(Crash):
                make(store, client, clock, base=MOCK_BASE, token=MOCK_TOKEN).tick()
            assert store.stats().pending == 1 and len(mock.STATE["incidents"]) == 1       # the server has it; the store does not know
    finally:
        store.close()                                                          # a restart: new process, empty builder
    with IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock) as restarted:
        assert restarted.stats().pending == 1
        result = make(restarted, client, clock, base=MOCK_BASE, token=MOCK_TOKEN).tick()
        statuses = ["stored"] * result.stored + ["duplicate"] * result.duplicate
        assert restarted.stats().pending == 0 and restarted.stats().delivered == 1
        assert statuses == (["duplicate"] if point == "send_before_record_delivered" else ["stored"])   # never stored twice
    ((key, held),) = mock.STATE["incidents"].items()
    assert held["incident"] == json.loads(frozen[0].document) and key[1] == frozen[0].incident_id


def test_against_the_real_mock_server_a_chain_of_versions_ends_with_the_latest(tmp_path, clock, shipped, mock):  # noqa: F811
    with IncidentStore.open(tmp_path / "nexus.db", endpoint_id=ENDPOINT, clock_ms=clock) as store:
        pipe = real_pipe(shipped, store)
        publisher = Publisher(pipe.builder, store)
        publisher.publish()
        advance_to_closed(pipe)
        publisher.publish()
        result = make(store, mock_client(mock), clock, base=MOCK_BASE, token=MOCK_TOKEN).tick()
        assert (result.stored, result.stale, result.rejected, result.transient) == (2, 0, 0, 0)
        ((_, held),) = mock.STATE["incidents"].items()
        assert (held["incident"]["incident_version"], held["incident"]["status"]) == (2, "closed")
        wrong = make(store, mock_client(mock), clock, base=MOCK_BASE, token="not-the-token")
        store._conn.execute("UPDATE incident_version SET state='pending'")
        assert wrong.tick().paused and store.stats().pending == 2             # the mock server answers 401: a global pause
