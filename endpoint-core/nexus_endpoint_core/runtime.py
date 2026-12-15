"""The seam the Agent Runtime (A8) implements. INTERFACE ONLY: no agent loop, no adapter, no threads live here.

An implementation is built from an ``AgentConfig`` out of the existing blocks:

    now        lambda: datetime.now(timezone.utc)                        see "Clock" below
    store      config.open_store(config)
    graph      ProcessGraph(clock=now)
    engine     RuleEngine(rules, endpoint_id=config.endpoint_id, clock=now, strict=True)
    builder    IncidentBuilder(engine, os=config.os_name, id_factory=store.new_incident_id, clock=now, strict=False)
    publisher  Publisher(builder, store)                        the only caller of builder.ack()
    client     transport.build_client(config)
    deliverer  Deliverer(store, client, config.server_url, config.token, max_per_tick=1)
    offset     ClockOffset()
    telemetry  Telemetry(store, delivery_totals=lambda: deliverer.totals, paused_until_ms=lambda: deliverer.paused_until_ms,
                         builder_stats=builder.stats)
    heartbeat  transport.HeartbeatSender(client, config, health=telemetry.tick, offset=offset, ip_addresses=...)

Threads (A5 plan, section 13: one loop thread and one I/O thread, plus the sensor's blocking reader):

    reader   ``for event in adapter.events(): queue.put(event)`` on a BOUNDED queue, nothing else.
    loop     owns graph, engine, builder and publisher (none of them is thread-safe). Takes what is queued, waiting at most
             1 s, calls ``on_events``, then ``tick(now)`` about once a second, events or not.
    I/O      owns client, deliverer, telemetry and heartbeat: ``result = deliverer.tick(); telemetry.tick();
             heartbeat.tick()``, then sleeps 1 s unless ``result.delivered``.

Shared between threads: the store (it has its own lock), the queue, and ``builder.stats()``, a read-only snapshot of
counters that telemetry takes from the I/O thread.

The heartbeat must not wait for a delivery backlog, hence ``max_per_tick=1``: it gets a turn after every incident request.
It can still wait for the one request in flight (connect 3 s, then 10 s per read or write; these are not a total deadline).
A larger ``max_per_tick`` multiplies that wait.

Adapter hazard: ``TetragonAdapter.events()`` (``endpoint-linux/``) is a blocking generator. With ``follow=True`` it sleeps
and yields NOTHING while the sensor is idle, so a single thread that iterates it cannot also call ``tick``: due incident
windows would not close until the next event. Hence the reader thread. One loop that alternates between reading and ticking
is possible only with an adapter that offers a non-blocking poll. A full queue blocks the reader (the export file is the
buffer; rotation can then lose lines). A reader that ends or raises must be reported:
``heartbeat.set_sensor(sensor_status="down")``.

``events_per_minute`` and ``dropped_events`` stay unset (omitted from the heartbeat) until the adapter has real counters.
Do not estimate them.

Clock: the live agent passes ``clock=`` on purpose; without it an incident window closes only when a later event arrives.
It is the ENDPOINT's clock, the same machine's clock the sensor's timestamps come from, so drift against the server does not
enter these comparisons. Do not correct it with the heartbeat offset: documents stay in endpoint time and the server applies
the offset. What does matter is a step of this clock (time sync after a VM pause, for example):

    forward    open incidents can pass their idle deadline early and be published as closed
    backward   closing is delayed by about the step; events stamped more than ``max_future_skew_seconds`` (300 s) ahead of
               the new time are ignored by the engine (``events_ignored_future``)

Keep the VM's clock synchronized (slewing, not stepping, while the agent runs). The same idle rule applies to a backlog
read at startup: an old incident is already due when it is first published.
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
        """Loop thread. For each event, in order: graph.apply, engine.evaluate, builder.process; then
        publisher.publish()."""

    def tick(self, now: datetime) -> None:
        """Loop thread, about once a second: publisher.publish() (closes due windows); every few minutes store.prune().
        It does no network I/O: delivery, telemetry and the heartbeat run on the I/O thread (module docstring). A failure
        in one step does not skip the others."""

    def stats(self) -> RuntimeStats:
        """Counters only: never the token or incident content."""

    def close(self) -> None:
        """Stop and join the I/O thread, a final publisher.publish(), then store.close() (the reader may be a daemon
        thread). Open in-memory incidents are abandoned (their last persisted version is delivered by the next run);
        nothing fabricates a closing version."""
