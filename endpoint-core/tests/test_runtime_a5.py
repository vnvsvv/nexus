"""The A8 seam: the blocks can be built exactly as ``runtime.py`` describes, from environment variables, and fit the interface.

The composition below lives only in this test (there is no agent loop in the package). Harness M: the repository mock server."""
from __future__ import annotations

from datetime import datetime, timezone

from a5_support import ENDPOINT, MOCK_TOKEN, l1_events, load_mock_server, mock_client
from nexus_endpoint_core import ProcessGraph, RuleEngine
from nexus_endpoint_core.clock import ClockOffset
from nexus_endpoint_core.config import load_config, open_store
from nexus_endpoint_core.incident import IncidentBuilder
from nexus_endpoint_core.publisher import Publisher
from nexus_endpoint_core.runtime import AgentRuntime, RuntimeStats
from nexus_endpoint_core.telemetry import Telemetry
from nexus_endpoint_core.transport import Deliverer, HeartbeatSender
from test_incident_a4a import shipped  # noqa: F401 - pytest fixture


class Composition:
    def __init__(self, config, rules, client) -> None:
        self.store = open_store(config)
        self.engine = RuleEngine(rules, endpoint_id=config.endpoint_id)   # no clock: the L1 events carry fixed times
        self.graph = ProcessGraph()
        self.builder = IncidentBuilder(self.engine, os=config.os_name, id_factory=self.store.new_incident_id,
                                       clock=lambda: datetime.now(timezone.utc), strict=False)
        self.publisher = Publisher(self.builder, self.store)
        self.deliverer = Deliverer(self.store, client, config.server_url, config.token, max_per_tick=1)
        self.offset = ClockOffset()
        self.telemetry = Telemetry(self.store, delivery_totals=lambda: self.deliverer.totals,
                                   paused_until_ms=lambda: self.deliverer.paused_until_ms, builder_stats=self.builder.stats)
        self.heartbeat = HeartbeatSender(client, config, health=self.telemetry.tick, offset=self.offset,
                                         ip_addresses=lambda: ["192.168.10.10"])

    def on_events(self, events) -> None:
        for event in events:
            self.graph.apply(event)
            self.builder.process(self.graph, event, self.engine.evaluate(self.graph, event))
        self.publisher.publish()

    def tick(self, now: datetime) -> None:
        self.publisher.publish()

    def io_round(self) -> None:                               # the body of the I/O thread
        self.deliverer.tick()
        self.telemetry.tick()
        self.heartbeat.tick()

    def stats(self) -> RuntimeStats:
        return RuntimeStats(self.store.stats(), self.builder.stats(), self.offset.value(), self.telemetry.last_success_ms)

    def close(self) -> None:
        self.publisher.publish()
        self.store.close()


def test_the_described_wiring_delivers_the_l1_incident_and_a_heartbeat(tmp_path, shipped):  # noqa: F811
    module = load_mock_server()
    config = load_config({"NEXUS_ENDPOINT_ID": ENDPOINT, "NEXUS_SERVER_URL": "https://testserver/api/v1",
                          "NEXUS_ENDPOINT_TOKEN": MOCK_TOKEN, "NEXUS_STORE_PATH": str(tmp_path / "o.db")}, os_name="linux")
    module.STATE["heartbeats"].clear()
    runtime: AgentRuntime = Composition(config, shipped, mock_client(module))
    runtime.on_events(l1_events())
    runtime.tick(datetime.now(timezone.utc))
    assert runtime.stats().store.pending == 1                 # tick() is the loop thread: no network I/O
    runtime.io_round()
    stats = runtime.stats()
    assert (stats.store.delivered, stats.store.pending) == (1, 0) and stats.builder.versions_acked >= 1
    assert stats.clock_offset_ms is not None and stats.last_success_ms is not None
    assert module.STATE["heartbeats"][ENDPOINT]["sensor_status"] == "ok"
    runtime.close()
