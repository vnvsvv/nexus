"""T12 (harness U): clock offset, discontinuity, heartbeat document and independence from delivery, telemetry and status.

Both clocks are injected, so every offset, round trip and clock step here is SYNTHETIC and exact; no precision is measured."""
from __future__ import annotations

import json
import logging
from datetime import datetime, timezone

import httpx
import pytest
from a5_support import ENDPOINT, Clock, answer, fake_version, incident_id, mock_transport_client
from nexus_contracts import Heartbeat, validate_against_schema
from nexus_endpoint_core.clock import ClockOffset
from nexus_endpoint_core.config import AgentConfig
from nexus_endpoint_core.graph import format_utc
from nexus_endpoint_core.incident import BuilderStats
from nexus_endpoint_core.store import IncidentStore, StoreFull, StoreLimits
from nexus_endpoint_core.telemetry import HealthReport, Telemetry
from nexus_endpoint_core.transport import Deliverer, HeartbeatSender

TOKEN = "synthetic-token"
BASE = "https://testserver/api/v1"
TELEMETRY_LOG = "nexus_endpoint_core.telemetry"
SERVER_START = 1_800_000_000_000.0


class Host:
    """An endpoint whose wall clock runs ``ahead_ms`` in front of the server, with its own monotonic clock."""

    def __init__(self, ahead_ms: float = 3000.0) -> None:
        self.server = SERVER_START
        self.mono = 5000.0
        self.ahead = ahead_ms

    def wall_ms(self) -> float:
        return self.server + self.ahead

    def monotonic(self) -> float:
        return self.mono

    def pass_time(self, seconds: float) -> None:
        self.server += seconds * 1000.0
        self.mono += seconds

    def offset(self) -> ClockOffset:
        return ClockOffset(wall_ms=self.wall_ms, monotonic=self.monotonic)

    def round_trip(self, offset: ClockOffset, rtt_s: float = 0.02, *, uplink: float = 0.5) -> bool:
        """One exchange; ``uplink`` is the share of the round trip before the server reads its clock."""
        sent = offset.probe()
        self.pass_time(rtt_s * uplink)
        server_ms = self.server
        self.pass_time(rtt_s * (1 - uplink))
        return offset.add(sent, server_ms)


# ------------------------------------------------------------------ the offset
@pytest.mark.parametrize("ahead", [3000.0, -3000.0, 0.0])
def test_sign_and_magnitude_positive_means_the_endpoint_is_ahead(ahead):
    host = Host(ahead)
    offset = host.offset()
    assert offset.value() is None                                       # nothing measured yet
    assert host.round_trip(offset)
    assert offset.value() == pytest.approx(ahead, abs=0.1)


def test_the_round_trip_is_monotonic_time_not_wall_time():
    host = Host()
    offset = host.offset()
    sent = offset.probe()
    host.mono += 0.05
    host.server += 50.0
    host.ahead += 150.0                                                 # a 150 ms wall correction, below the step threshold
    assert offset.add(sent, host.server - 25.0) is True                 # t1 - t0 is 200 ms on the wall, 50 ms monotonic
    assert offset._samples[-1].rtt_ms == pytest.approx(50.0)


def test_the_smallest_round_trip_wins_among_eight():
    host = Host()
    offset = host.offset()
    host.round_trip(offset, 0.002, uplink=1.0)                          # asymmetric: estimate is ahead - 1 ms
    assert offset.value() == pytest.approx(2999.0, abs=0.1)
    for rtt in (0.4, 0.3, 0.2, 0.1, 0.5, 0.6, 0.7):
        host.pass_time(30)
        host.round_trip(offset, rtt, uplink=1.0)
    assert offset.value() == pytest.approx(2999.0, abs=0.1)             # still the best of 8
    host.pass_time(30)
    host.round_trip(offset, 0.8, uplink=1.0)                            # the 9th pushes the first one out
    assert offset.value() == pytest.approx(3000.0 - 50.0, abs=0.1)      # now the 100 ms round trip


def test_a_slow_round_trip_is_discarded():
    host = Host()
    offset = host.offset()
    assert host.round_trip(offset, 1.001) is False
    assert offset.value() is None
    assert host.round_trip(offset, 0.999) is True


def test_samples_expire_after_five_minutes_of_monotonic_time():
    host = Host()
    offset = host.offset()
    host.round_trip(offset)
    host.pass_time(299)
    assert offset.value() is not None
    host.pass_time(2)
    assert offset.value() is None


@pytest.mark.parametrize("step", [201.0, -201.0, 3_600_000.0])
def test_a_wall_step_invalidates_every_sample(step):
    host = Host()
    offset = host.offset()
    for _ in range(3):
        host.round_trip(offset)
        host.pass_time(30)
    host.ahead += step
    assert offset.value() is None
    assert host.round_trip(offset) is True                              # a new measurement of the new clock
    assert offset.value() == pytest.approx(3000.0 + step, abs=0.1)


def test_slew_below_the_threshold_keeps_the_samples():
    host = Host()
    offset = host.offset()
    host.round_trip(offset)
    host.ahead += 199.0
    assert offset.value() == pytest.approx(3000.0, abs=0.1)


def test_a_step_during_the_request_discards_that_round_trip_and_the_old_ones():
    host = Host()
    offset = host.offset()
    host.round_trip(offset)
    sent = offset.probe()
    host.pass_time(0.02)
    host.ahead += 5000.0
    assert offset.add(sent, host.server) is False
    assert offset.value() is None


# ------------------------------------------------------------------ the heartbeat
def config(tmp_path, **changes) -> AgentConfig:
    values = dict(endpoint_id=ENDPOINT, os_name="linux", server_url=BASE, token=TOKEN, store_path=tmp_path / "o.db")
    return AgentConfig(**{**values, **changes})


class Api:
    """A stand-in server on the Host's clock: records requests, answers ``status`` or raises ``error``."""

    def __init__(self, host: Host) -> None:
        self.host = host
        self.requests: list[httpx.Request] = []
        self.status = 200
        self.error: Exception | None = None
        self.body: object = None
        self.incident_status = 200

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        if request.url.path.endswith("/incidents"):
            return answer(request) if self.incident_status == 200 else httpx.Response(self.incident_status)
        if self.error is not None:
            raise self.error
        self.host.pass_time(0.01)
        now = datetime.fromtimestamp(self.host.server / 1000.0, tz=timezone.utc)
        self.host.pass_time(0.01)
        body = self.body if self.body is not None else {"server_time_utc": format_utc(now), "ti_hashes_version": "none",
                                                        "config_hints": {}}
        return httpx.Response(self.status, json=body)

    def beats(self) -> list[dict]:
        return [json.loads(r.content) for r in self.requests if r.url.path.endswith("/heartbeat")]


def sender(tmp_path, host: Host, api: Api, **changes) -> HeartbeatSender:
    values = dict(health=lambda: HealthReport("ok", 3), offset=host.offset(), monotonic=host.monotonic,
                  ip_addresses=lambda: ["192.168.10.10"])
    return HeartbeatSender(mock_transport_client(api), config(tmp_path), **{**values, **changes})


def test_the_document_is_the_contract_heartbeat_and_reports_the_previous_offset(tmp_path):
    host, api = Host(), None
    api = Api(host)
    beat = sender(tmp_path, host, api)
    first = beat.tick()
    assert (first.sent, first.ok, first.sampled) == (True, True, True)
    host.pass_time(30)
    beat.tick()
    one, two = api.beats()
    for body in (one, two):
        assert validate_against_schema("heartbeat", body) == []
        Heartbeat.model_validate(body)
    assert "clock_offset_ms" not in one                                 # none measured yet: omitted, never a zero
    assert two["clock_offset_ms"] == pytest.approx(3000.0, abs=1.0)
    assert (one["endpoint_id"], one["os"], one["ip_addresses"]) == (ENDPOINT, "linux", ["192.168.10.10"])
    assert (one["sensor_status"], one["outbox_depth"], one["dry_run"], one["agent_version"]) == ("ok", 3, True, "0.1.0")
    assert one["sent_at_utc"] == "2027-01-15T08:00:03.000Z"             # the endpoint's own clock, 3 s ahead
    request = api.requests[0]
    assert str(request.url) == f"{BASE}/endpoints/{ENDPOINT}/heartbeat"
    assert request.headers["Authorization"] == f"Bearer {TOKEN}" and TOKEN.encode() not in request.content
    assert request.extensions["timeout"]["read"] == 5.0 and request.extensions["timeout"]["connect"] == 3.0
    assert TOKEN not in repr(beat)


def test_it_sends_every_thirty_seconds(tmp_path):
    host = Host()
    api = Api(host)
    beat = sender(tmp_path, host, api)
    sent = []
    for _ in range(95):
        sent.append(beat.tick().sent)
        host.pass_time(1)
    assert sum(sent) == len(api.beats()) == 4                           # at 0, 30, 60 and 90 s


def test_a_wall_step_between_beats_sends_no_offset(tmp_path):
    host = Host()
    api = Api(host)
    beat = sender(tmp_path, host, api)
    beat.tick()
    host.pass_time(10)
    host.ahead += 1000.0
    assert beat.tick().sent is False                                    # an ordinary tick notices the step
    assert beat.offset.value() is None
    host.pass_time(20)
    beat.tick()
    assert "clock_offset_ms" not in api.beats()[-1]


def test_the_adapter_counters_and_the_worse_status_are_reported(tmp_path):
    host = Host()
    api = Api(host)
    report = [HealthReport("degraded", None)]
    beat = sender(tmp_path, host, api, health=lambda: report[0])
    beat.tick()
    beat.set_sensor(sensor_status="down", events_per_minute=4.5, dropped_events=2)
    host.pass_time(30)
    report[0] = HealthReport("ok", 0)
    beat.tick()
    one, two = api.beats()
    assert one["sensor_status"] == "degraded" and "outbox_depth" not in one
    assert (two["sensor_status"], two["events_per_minute"], two["dropped_events"], two["outbox_depth"]) == ("down", 4.5, 2, 0)
    with pytest.raises(ValueError):
        beat.set_sensor(sensor_status="fine")


@pytest.mark.parametrize("failure, code", [
    ({"status": 500}, "http_500"), ({"status": 401}, "http_401"), ({"status": 400}, "http_400"), ({"status": 307}, "http_307"),
    ({"error": httpx.ConnectError("x")}, "connect_error"), ({"error": httpx.ReadTimeout("x")}, "timeout"),
    ({"body": {"nothing": 1}}, "bad_body"), ({"body": {"server_time_utc": "soon"}}, "bad_body"),
    ({"body": ["not", "an", "object"]}, "bad_body")])
def test_a_failed_beat_gives_no_sample_and_is_retried_in_thirty_seconds(tmp_path, failure, code, caplog):
    host = Host()
    api = Api(host)
    for name, value in failure.items():
        setattr(api, name, value)
    beat = sender(tmp_path, host, api)
    with caplog.at_level(logging.WARNING):
        result = beat.tick()
        host.pass_time(5)
        assert beat.tick().sent is False                                # never an early retry
        host.pass_time(25)
        again = beat.tick()
    assert (result.ok, result.code, result.sampled, again.sent) == (False, code, False, True)
    assert beat.offset.value() is None
    assert caplog.text.count("heartbeat failed") == 1 and TOKEN not in caplog.text      # logged on change, not every time


def test_a_broken_input_never_escapes_the_tick(tmp_path, caplog):
    host = Host()
    api = Api(host)

    def broken():
        raise OSError("interface list /secret/path")

    beat = sender(tmp_path, host, api, ip_addresses=broken)
    with caplog.at_level(logging.WARNING):
        result = beat.tick()
    assert (result.sent, result.code) == (False, "invalid") and api.requests == []
    assert "/secret/path" not in caplog.text


@pytest.mark.parametrize("heartbeat_status, incident_status", [(500, 200), (401, 200), (200, 500), (200, 401)])
def test_neither_sender_blocks_or_pauses_the_other(tmp_path, heartbeat_status, incident_status):
    host = Host()
    api = Api(host)
    api.status, api.incident_status = heartbeat_status, incident_status
    with IncidentStore.open(tmp_path / "o.db", endpoint_id=ENDPOINT) as store:
        store.persist([fake_version()])
        deliverer = Deliverer(store, mock_transport_client(api), BASE, TOKEN)
        beat = sender(tmp_path, host, api)
        delivery, heartbeat = deliverer.tick(), beat.tick()
    assert heartbeat.sent and heartbeat.ok == (heartbeat_status == 200)
    assert delivery.attempted == 1 and delivery.delivered == (1 if incident_status == 200 else 0)
    assert delivery.paused == (incident_status == 401)                   # only delivery's own answer pauses delivery


# ------------------------------------------------------------------ telemetry and the status mapping
class Watch:
    def __init__(self, store: IncidentStore, **changes) -> None:
        self.mono = 100.0
        self.totals: dict[str, int] = {}
        self.paused_until = 0
        self.builder = BuilderStats()
        self.clock = Clock()
        self.telemetry = Telemetry(store, delivery_totals=lambda: self.totals, paused_until_ms=lambda: self.paused_until,
                                   builder_stats=lambda: self.builder, clock_ms=self.clock, monotonic=lambda: self.mono, **changes)

    def tick(self, after: float = 0.0) -> HealthReport:
        self.mono += after
        self.clock.advance(after)
        return self.telemetry.tick()


def records(caplog) -> list[dict]:
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == TELEMETRY_LOG]


def open_small(tmp_path, **limits) -> IncidentStore:
    return IncidentStore.open(tmp_path / "o.db", StoreLimits(**limits), endpoint_id=ENDPOINT)


def test_outbox_depth_is_the_pending_rows(tmp_path):
    with open_small(tmp_path) as store:
        watch = Watch(store)
        assert watch.tick() == HealthReport("ok", 0, ())
        store.persist([fake_version(incident_id(n)) for n in (1, 2, 3)])
        assert watch.tick().outbox_depth == 3


def test_degraded_above_eighty_percent_of_either_pending_cap(tmp_path):
    with open_small(tmp_path, max_pending_rows=10) as store:
        watch = Watch(store)
        store.persist([fake_version(incident_id(n)) for n in range(8)])
        assert watch.tick().sensor_status == "ok"
        store.persist([fake_version(incident_id(8))])
        assert watch.tick().reasons == ("pending_above_80_percent",)
    with open_small(tmp_path / "bytes", max_pending_bytes=1000) as store:
        store.persist([fake_version(pad=700)])
        assert Watch(store).tick().reasons == ("pending_above_80_percent",)


def test_a_refused_persist_is_degraded_for_five_minutes(tmp_path):
    with open_small(tmp_path, max_pending_rows=1, max_rows=10) as store:
        watch = Watch(store)
        store.persist([fake_version(incident_id(1))])
        with pytest.raises(StoreFull):
            store.persist([fake_version(incident_id(2))])
        assert "store_refused_recently" in watch.tick().reasons
        assert "store_refused_recently" in watch.tick(299).reasons
        assert "store_refused_recently" not in watch.tick(2).reasons


def test_ten_minutes_without_a_success_while_rows_wait(tmp_path):
    with open_small(tmp_path) as store:
        watch = Watch(store)
        watch.tick()
        watch.tick(3600)                                                # an empty outbox is never "stalled"
        store.persist([fake_version(incident_id(1))])
        assert watch.tick().sensor_status == "ok"                       # the ten minutes start now
        assert watch.tick(599).sensor_status == "ok"
        assert watch.tick(2).reasons == ("no_delivery_for_10_minutes",)
        watch.totals = {"stale": 1}                                     # any protocol completion counts
        assert watch.tick().sensor_status == "ok"
        assert watch.telemetry.last_success_ms == watch.clock.now
        assert watch.tick(601).reasons == ("no_delivery_for_10_minutes",)


def test_quarantined_corrupt_and_moved_aside_are_degraded(tmp_path):
    with open_small(tmp_path) as store:
        store.persist([fake_version(incident_id(1)), fake_version(incident_id(2))])
        store._conn.execute("UPDATE incident_version SET state='quarantined' WHERE incident_id=?", (incident_id(1),))
        store._conn.execute("UPDATE incident_version SET state='corrupt' WHERE incident_id=?", (incident_id(2),))
        report = Watch(store).tick()
        assert report.reasons == ("quarantined_rows", "corrupt_rows") and report.outbox_depth == 0
    (tmp_path / "broken").mkdir()
    (tmp_path / "broken" / "o.db").write_bytes(b"this is not a database" * 100)
    with open_small(tmp_path / "broken") as store:
        assert Watch(store).tick().reasons == ("store_moved_aside",)


def test_physical_size_above_150_percent_of_the_logical_cap(tmp_path):
    with open_small(tmp_path, max_logical_bytes=1000) as store:
        assert Watch(store).tick().reasons == ("store_oversize",)        # an empty SQLite file set is already larger


def test_an_unreadable_store_is_degraded_not_an_exception(tmp_path):
    store = open_small(tmp_path)
    watch = Watch(store)
    store.close()
    assert watch.tick() == HealthReport("degraded", None, ("store_unavailable",))


def test_logged_every_sixty_seconds_and_at_once_on_a_state_change(tmp_path, caplog):
    with open_small(tmp_path, max_pending_rows=1, max_rows=10) as store, caplog.at_level(logging.INFO, logger=TELEMETRY_LOG):
        watch = Watch(store)
        for _ in range(60):
            watch.tick(1)
        assert len(records(caplog)) == 1                                # the first tick only
        watch.tick(1)
        assert len(records(caplog)) == 2                                # sixty seconds later
        watch.paused_until = watch.clock.now + 120_000
        watch.tick(1)
        assert records(caplog)[-1]["delivery_failures"]["auth_paused"] is True and len(records(caplog)) == 3
        store.persist([fake_version(incident_id(1))])
        for _ in range(5):                                              # a full store refusing again and again: one change
            with pytest.raises(StoreFull):
                store.persist([fake_version(incident_id(2))])
            watch.tick(1)
        assert len(records(caplog)) == 4
        assert records(caplog)[-1]["data_loss"]["store_refused"] == 1


def test_the_four_categories_stay_separate_and_carry_no_content(tmp_path, caplog):
    with open_small(tmp_path) as store, caplog.at_level(logging.INFO, logger=TELEMETRY_LOG):
        store.persist([fake_version(incident_id(n), tag="SECRET-CONTENT") for n in (1, 2, 3)])
        store._conn.execute("UPDATE incident_version SET state='quarantined' WHERE incident_id=?", (incident_id(1),))
        store._conn.execute("UPDATE incident_version SET state='rejected' WHERE incident_id=?", (incident_id(2),))
        watch = Watch(store)
        watch.totals = {"attempted": 7, "transient": 4}
        watch.builder = BuilderStats(matches_dropped_capacity=2, versions_frozen=9)
        watch.tick()
    (record,) = records(caplog)
    assert record["delivery_failures"] == {"attempted": 7, "transient": 4, "auth_paused": False, "suspect_rows": 0}
    assert record["quarantine"] == {"quarantined": 1} and record["rejection"] == {"rejected": 1}
    assert record["data_loss"] == {"store_refused": 0, "rejected_pruned": 0, "corrupt_rows": 0, "corrupt_files": 0,
                                   "builder": {"matches_dropped_capacity": 2}}
    assert record["outbox_depth"] == 1
    for secret in ("SECRET-CONTENT", "INC-", ENDPOINT, "http"):
        assert secret not in caplog.text
