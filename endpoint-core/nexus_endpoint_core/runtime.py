"""The seam the Agent Runtime (A8) implements. INTERFACE ONLY: no agent loop, no adapter, no threads live here.

An implementation is built from an ``AgentConfig`` out of the existing blocks:

    store      config.open_store(config)
    builder    IncidentBuilder(engine, os=config.os_name, id_factory=store.new_incident_id, clock=<UTC now>, strict=False)
               (without ``clock=`` an incident window closes only when a later event arrives, never on a timer)
    publisher  Publisher(builder, store)                        the only caller of builder.ack()
    client     transport.build_client(config)
    deliverer  Deliverer(store, client, config.server_url, config.token)
    offset     ClockOffset()
    telemetry  Telemetry(store, delivery_totals=lambda: deliverer.totals, paused_until_ms=lambda: deliverer.paused_until_ms,
                         builder_stats=builder.stats)
    heartbeat  transport.HeartbeatSender(client, config, health=telemetry.tick, offset=offset, ip_addresses=...)

Threads: one loop thread (events, publish) and at most one I/O thread (delivery, heartbeat, telemetry); the only state they
share is the store, which has its own lock. A slow delivery round must not starve the heartbeat.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from nexus_contracts import HostEvent

from .incident import BuilderStats
from .store import StoreStats


@dataclass(frozen=True)
class RuntimeStats:
    store: StoreStats
    builder: BuilderStats
    clock_offset_ms: float | None = None        # ClockOffset.value()
    last_success_ms: int | None = None          # Telemetry.last_success_ms


class AgentRuntime(Protocol):
    def on_events(self, events: Iterable[HostEvent]) -> None:
        """For each event, in order: graph.apply, engine.evaluate, builder.process; then publisher.publish()."""

    def tick(self, now: datetime) -> None:
        """About once a second: publisher.publish() (closes due windows), deliverer.tick(), telemetry.tick(),
        heartbeat.tick(); every few minutes store.prune(). A failure in one step does not skip the others."""

    def stats(self) -> RuntimeStats:
        """Counters only: never the token or incident content."""

    def close(self) -> None:
        """A final publisher.publish(), then store.close(). Open in-memory incidents are abandoned (their last persisted
        version is delivered by the next run); nothing fabricates a closing version."""
