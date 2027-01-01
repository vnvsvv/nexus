"""A8 agent runtime: offline tests. A fake adapter stands in for the sensor and the repo's mock server (in process) or an
httpx.MockTransport for the server. Nothing here is Gate G1 evidence: no sensor, lab or live server is involved."""
from __future__ import annotations

import json
import logging
import socket
import threading
import time
from collections.abc import Callable
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from nexus_contracts import HostEvent, validate_against_schema
from nexus_endpoint_core import agent as agent_module
from nexus_endpoint_core import parse_utc
from nexus_endpoint_core.agent import Agent, route_addresses
from nexus_endpoint_core.config import AgentConfig, ConfigError, load_config, open_store
from nexus_endpoint_core.transport import HeartbeatResult

from a5_support import ENDPOINT, MOCK_TOKEN, ROOT, answer, l1_events, load_mock_server, mock_client, mock_transport_client

RULES = ROOT / "contracts" / "rules"
HOST_IP = "192.0.2.10"                       # documentation address
BASE = "https://testserver/api/v1"


class Adapter:
    """Yields ``events``, then blocks like a followed export file (``follow=True``) or ends, or raises."""

    def __init__(self, events: list[HostEvent] = (), *, follow: bool = True, error: Exception | None = None) -> None:
        self._events, self._follow, self._error = list(events), follow, error
        self.release = threading.Event()
        self.yielded = 0

    def events(self):
        for event in self._events:
            self.yielded += 1
            yield event
        if self._error is not None:
            raise self._error
        if self._follow:
            self.release.wait(30)


class Clock:
    """The endpoint clock, a few seconds after the last L1 event unless moved."""

    def __init__(self) -> None:
        self.now = parse_utc(l1_events()[-1].timestamp_utc) + timedelta(seconds=3)

    def __call__(self):
        return self.now


class Beats:
    """Stands in for the HeartbeatSender: records what the agent reports."""

    def __init__(self, ok: bool = True) -> None:
        self.ok, self.statuses = ok, []

    def set_sensor(self, *, sensor_status: str = "ok", events_per_minute=None, dropped_events=None) -> None:
        assert events_per_minute is None and dropped_events is None          # no real counters yet: never estimated
        self.statuses.append(sensor_status)

    def tick(self) -> HeartbeatResult:
        return HeartbeatResult(sent=True, ok=self.ok)


def environment(tmp_path: Path, **extra: str) -> dict[str, str]:
    return {"NEXUS_ENDPOINT_ID": ENDPOINT, "NEXUS_SERVER_URL": BASE, "NEXUS_ENDPOINT_TOKEN": MOCK_TOKEN,
            "NEXUS_STORE_PATH": str(tmp_path / "o.db"), "NEXUS_RULES_DIR": str(RULES), "NEXUS_HOST_IPS": HOST_IP, **extra}


def config_for(tmp_path: Path, **extra: str) -> AgentConfig:
    return load_config(environment(tmp_path, **extra), os_name="linux")


def refused(_: httpx.Request) -> httpx.Response:
    raise httpx.ConnectError("refused")


def build(tmp_path: Path, adapter: Adapter | None = None, *, handler=answer, **kwargs) -> Agent:
    kwargs.setdefault("client", mock_transport_client(handler))
    kwargs.setdefault("clock", Clock())
    return Agent(adapter or Adapter(), config_for(tmp_path), **kwargs)


def wait_for(condition: Callable[[], object], what: str, seconds: float = 20.0) -> None:
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.02)


def stored(config: AgentConfig) -> list[tuple[str, int, str]]:
    store = open_store(config)                      # also proves the agent released the store's lock
    try:
        return [tuple(r) for r in store._conn.execute(
            "SELECT incident_id, version, state FROM incident_version ORDER BY incident_id, version")]
    finally:
        store.close()


# ------------------------------------------------------------------ the whole path, three threads
def test_run_delivers_l1_and_closes_its_window_while_the_adapter_is_idle(tmp_path):
    module = load_mock_server()
    module.STATE["heartbeats"].clear()
    config, clock, adapter = config_for(tmp_path), Clock(), Adapter(l1_events())
    agent = Agent(adapter, config, client=mock_client(module), clock=clock, tick_interval_s=0.05, io_interval_s=0.05)
    loop = threading.Thread(target=agent.run)
    loop.start()
    try:
        def latest() -> dict:
            versions = [entry["incident"] for entry in list(module.STATE["incidents"].values())]
            return max(versions, key=lambda d: d["incident_version"], default={})

        wait_for(lambda: latest().get("connections"), "the incident with its connection")
        wait_for(lambda: ENDPOINT in module.STATE["heartbeats"], "a heartbeat")
        assert latest()["status"] != "closed"
        clock.now += timedelta(seconds=600)      # no further event: only tick() can notice that the window is over
        wait_for(lambda: latest()["status"] == "closed", "the closed version")
    finally:
        agent.stop()
        loop.join(20)
        adapter.release.set()
    assert not loop.is_alive() and not agent._io.is_alive()
    document = latest()
    assert validate_against_schema("incident", document) == []
    assert document["endpoint_id"] == ENDPOINT and {"T1059.004", "T1005", "T1041"} <= set(document["technique_ids"])
    beat = module.STATE["heartbeats"][ENDPOINT]
    assert (beat["ip_addresses"], beat["sensor_status"], beat["dry_run"]) == ([HOST_IP], "ok", True)
    assert beat.get("events_per_minute") is None and beat.get("dropped_events") is None
    assert agent.counters()["events_processed"] == len(l1_events())
    assert {state for _, _, state in stored(config)} == {"delivered"}


def test_stop_releases_a_reader_blocked_on_a_full_queue(tmp_path):
    adapter = Adapter(l1_events())
    agent = build(tmp_path, adapter, queue_size=1)
    agent._reader.start()
    wait_for(lambda: agent._queue.full() and agent.counters().get("reader_stalls"), "a stall")
    agent.close()
    agent._reader.join(5)
    assert not agent._reader.is_alive() and not agent._sensor_down.is_set()


def test_a_full_queue_blocks_the_reader_loses_nothing_and_reports_degraded(tmp_path):
    events = l1_events()
    agent = build(tmp_path, Adapter(events, follow=False), queue_size=2)
    beats = agent._heartbeat = Beats(ok=False)
    agent._reader.start()
    wait_for(lambda: agent.counters().get("reader_stalls"), "a stall")
    assert agent._queue.qsize() == 2 and agent.adapter.yielded == 3          # the adapter is not drained ahead
    agent._io_step()
    seen: list[str] = []
    while len(seen) < len(events):
        seen += [e.event_id for e in agent._take(1.0)]
    agent._reader.join(5)
    assert seen == [e.event_id for e in events]
    agent._io_step()                                  # the stream of this adapter has now ended: down wins
    agent._sensor_down.clear()
    agent._io_step()                                  # no heartbeat got through yet: the stall is still reported
    beats.ok = True
    agent._io_step()
    agent._io_step()
    assert beats.statuses == ["degraded", "down", "degraded", "degraded", "ok"]
    agent.close()


@pytest.mark.parametrize("adapter", [Adapter(follow=False), Adapter(error=OSError("secret /var/log/path"))],
                         ids=["ends", "raises"])
def test_a_dead_sensor_stream_is_reported_down_and_delivery_goes_on(tmp_path, caplog, adapter):
    agent = build(tmp_path, adapter)
    beats = agent._heartbeat = Beats()
    agent.on_events(l1_events())
    with caplog.at_level(logging.DEBUG, logger="nexus_endpoint_core"):
        agent._read()
    assert agent._io_step() is True                   # the persisted incident is still delivered
    assert beats.statuses == ["down"]
    assert "secret" not in caplog.text and "sensor event stream" in caplog.text
    agent.close()


# ------------------------------------------------------------------ failure isolation
def test_a_bad_event_is_counted_and_the_others_are_still_detected(tmp_path, caplog, monkeypatch):
    agent = build(tmp_path)
    events = l1_events()
    malformed = events[0].model_copy(update={"event_id": f"{ENDPOINT}:evt-0000000000f1", "timestamp_utc": "yesterday"})
    broken = events[0].model_copy(update={"event_id": f"{ENDPOINT}:evt-0000000000f2"})
    real = agent.engine.evaluate

    def evaluate(graph, event):
        if event.event_id.endswith("f2"):
            raise RuntimeError("command line with a password")
        return real(graph, event)

    monkeypatch.setattr(agent.engine, "evaluate", evaluate)
    agent.on_events([malformed, broken, *events])
    assert (agent.counters()["events_rejected"], agent.counters()["event_errors"]) == (1, 1)
    assert agent.counters()["events_processed"] == len(events) and agent.stats().store.pending == 1
    assert "password" not in caplog.text and "RuntimeError" in caplog.text
    agent.close()


def test_memory_error_ends_run_after_closing(tmp_path, monkeypatch):
    adapter = Adapter(l1_events())
    agent = build(tmp_path, adapter, tick_interval_s=0.05)

    def evaluate(graph, event):
        raise MemoryError

    monkeypatch.setattr(agent.engine, "evaluate", evaluate)
    with pytest.raises(MemoryError):
        agent.run()
    adapter.release.set()
    assert agent._closed and stored(agent.config) == []


def test_tick_runs_prune_even_when_publishing_fails(tmp_path, monkeypatch):
    agent = build(tmp_path)
    pruned: list[bool] = []

    def fail():
        raise RuntimeError("no")

    monkeypatch.setattr(agent.publisher, "publish", fail)
    monkeypatch.setattr(agent.store, "prune", lambda: pruned.append(True))
    agent.tick(agent._clock())
    assert pruned == [] and agent.counters()["publish_errors"] == 1          # not due yet
    agent._prune_due = 0.0
    agent.tick(agent._clock())
    agent.tick(agent._clock())
    assert pruned == [True] and agent.counters()["publish_errors"] == 3
    monkeypatch.undo()
    agent.close()


# ------------------------------------------------------------------ durability
def test_close_processes_what_was_already_read(tmp_path):
    agent = build(tmp_path, handler=refused)
    for event in l1_events():
        agent._queue.put(event)
    agent.close()
    agent.close()                                                           # idempotent
    assert [(version, state) for _, version, state in stored(agent.config)] == [(1, "pending")]
    with pytest.raises(RuntimeError):
        agent.run()


def test_the_next_run_delivers_what_the_previous_one_could_not(tmp_path):
    first = build(tmp_path, handler=refused)
    first.on_events(l1_events())
    assert first._io_step() is False
    first.close()
    sent: list[bytes] = []

    def accept(request: httpx.Request) -> httpx.Response:
        sent.append(request.content)
        return answer(request)

    second = build(tmp_path, handler=accept)
    second._heartbeat = Beats()
    wait_for(second._io_step, "the retry to be due")
    second.close()
    assert len(sent) == 1 and {state for _, _, state in stored(second.config)} == {"delivered"}


def test_run_after_stop_processes_nothing_and_closes(tmp_path):
    agent = build(tmp_path, Adapter(l1_events()), handler=refused)
    agent.stop()
    agent.run()
    assert agent._closed
    agent.adapter.release.set()


# ------------------------------------------------------------------ configuration and construction
def test_rules_and_host_ip_settings(tmp_path):
    config = config_for(tmp_path, NEXUS_HOST_IPS=" 192.0.2.10 , 2001:DB8:0::1 ")
    assert (config.rules_dir, config.host_ips) == (RULES, ("192.0.2.10", "2001:db8::1"))
    unset = config_for(tmp_path, NEXUS_RULES_DIR="", NEXUS_HOST_IPS="")
    assert (unset.rules_dir, unset.host_ips) == (None, ())


@pytest.mark.parametrize("name, value", [
    ("NEXUS_RULES_DIR", "does-not-exist-7f3a"), ("NEXUS_HOST_IPS", "linux-vm-01"), ("NEXUS_HOST_IPS", "127.0.0.1"),
    ("NEXUS_HOST_IPS", "0.0.0.0"), ("NEXUS_HOST_IPS", "fe80::1%eth0"), ("NEXUS_HOST_IPS", "192.0.2.10,192.0.2.0/24")])
def test_bad_runtime_settings_name_the_variable_only(tmp_path, name, value):
    with pytest.raises(ConfigError) as caught:
        config_for(tmp_path, **{name: value})
    assert name in str(caught.value) and value not in str(caught.value)


def test_the_new_settings_are_documented():
    text = (ROOT / "endpoint-core" / ".env.example").read_text(encoding="utf-8")
    assert "NEXUS_RULES_DIR" in text and "NEXUS_HOST_IPS" in text


def test_the_agent_fails_closed_before_it_takes_the_store(tmp_path):
    with pytest.raises(ConfigError, match="NEXUS_RULES_DIR"):
        Agent(Adapter(), config_for(tmp_path, NEXUS_RULES_DIR=""))
    empty = tmp_path / "rules-empty"
    empty.mkdir()
    with pytest.raises(ValueError):
        Agent(Adapter(), config_for(tmp_path, NEXUS_RULES_DIR=str(empty)))
    assert not (tmp_path / "o.db").exists()


def test_a_failure_after_the_store_opened_releases_it(tmp_path, monkeypatch):
    def fail(config):
        raise ConfigError("NEXUS_CA_BUNDLE cannot be loaded")

    monkeypatch.setattr(agent_module, "build_client", fail)
    with pytest.raises(ConfigError):
        Agent(Adapter(), config_for(tmp_path))
    assert stored(config_for(tmp_path)) == []


def test_the_default_client_and_route_discovery_are_wired(tmp_path, monkeypatch):
    monkeypatch.setattr(agent_module, "route_addresses", lambda url: (HOST_IP,) if url == BASE else ())
    agent = Agent(Adapter(), config_for(tmp_path, NEXUS_HOST_IPS=""))       # builds a verified HTTPS client; sends nothing
    assert agent._heartbeat._ip_addresses() == (HOST_IP,)
    agent.close()
    assert agent._client.is_closed


@pytest.mark.parametrize("resolved, local, expected", [
    ([(socket.AF_INET, "192.0.2.1")], {"192.0.2.1": "192.0.2.10"}, ("192.0.2.10",)),
    ([(socket.AF_INET6, "2001:db8::2"), (socket.AF_INET, "192.0.2.1"), (socket.AF_INET, "192.0.2.3")],
     {"2001:db8::2": "fe80::5%3", "192.0.2.1": "192.0.2.10", "192.0.2.3": "192.0.2.10"}, ("192.0.2.10",)),
    ([(socket.AF_INET, "127.0.0.1")], {"127.0.0.1": "127.0.0.1"}, ()),
    ([(socket.AF_INET, "192.0.2.1")], {}, ()),                              # no route
], ids=["one", "link_local_skipped_and_deduplicated", "loopback", "no_route"])
def test_route_addresses(monkeypatch, resolved, local, expected):
    class Probe:
        def __init__(self, *_):
            self.address = ""

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def connect(self, address):
            if address[0] not in local:
                raise OSError("unreachable")
            self.address = address[0]

        def getsockname(self):
            return (local[self.address], 40000)

    monkeypatch.setattr(agent_module.socket, "getaddrinfo",
                        lambda *a, **k: [(family, socket.SOCK_DGRAM, 17, "", (ip, 8443)) for family, ip in resolved])
    monkeypatch.setattr(agent_module.socket, "socket", Probe)
    assert route_addresses("https://server.invalid:8443/api/v1") == expected


def test_refused_events_and_the_adapters_losses_are_logged_as_data_loss(tmp_path, caplog):
    bad = l1_events()[0].model_copy(update={"timestamp_utc": "SECRET-not-a-time"})
    adapter = Adapter()
    adapter.losses = lambda: {"records_rejected": 3, "records_missed": 0}
    agent = build(tmp_path, adapter)
    with caplog.at_level(logging.INFO, logger="nexus_endpoint_core.telemetry"):
        agent.on_events([bad])
        agent._io_step()
    agent.close()
    record = [json.loads(r.getMessage()) for r in caplog.records if "endpoint_telemetry" in r.getMessage()][-1]
    assert record["data_loss"]["runtime"] == {"records_rejected": 3, "events_rejected": 1}
    assert record["sensor_status"] == "ok" and "SECRET" not in caplog.text
