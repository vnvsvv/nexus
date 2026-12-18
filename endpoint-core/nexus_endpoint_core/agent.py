"""A8 agent runtime: sensor adapter -> process graph -> rule engine -> incident builder -> durable store -> server.

    Agent(adapter, config).run()          # config = load_config(os_name="linux"); blocks until agent.stop()

``Agent`` implements ``runtime.AgentRuntime``; that module's docstring explains the wiring, the clock and the heartbeat.
No response action and no command polling happen here: the agent observes, records and reports.

Threads:

    reader   ``adapter.events()`` -> a bounded queue, nothing else (daemon: the generator blocks while the sensor is idle)
    loop     the thread that calls ``run()``; it alone touches the graph, engine, builder and publisher
    I/O      delivery (one request per turn), telemetry and heartbeat

Failure behaviour:

* A full queue blocks the reader, so the sensor's export file is the buffer (rotation can then lose lines). The next
  heartbeat says ``degraded``.
* A sensor stream that ends or raises is reported as ``down``. It is not restarted: the adapter would read again from
  wherever it starts. Delivery and the heartbeat continue.
* One bad event is counted and skipped. ``MemoryError`` ends ``run()`` (after ``close()``): the service manager restarts
  the process and the durable store keeps what was persisted.
* Counted failures are logged by exception type only, never with event or incident content.
"""
from __future__ import annotations

import ipaddress
import logging
import queue
import socket
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any, Protocol
from urllib.parse import urlsplit

from nexus_contracts import HostEvent

from .clock import ClockOffset
from .config import AgentConfig, ConfigError, open_store, usable_host_ip
from .engine import RuleEngine
from .graph import ProcessGraph
from .incident import IncidentBuilder
from .publisher import Publisher
from .rules import RuleSet, load_rules
from .runtime import RuntimeStats
from .telemetry import Telemetry
from .transport import Deliverer, HeartbeatSender, build_client

log = logging.getLogger(__name__)

QUEUE_SIZE = 10_000          # events read but not yet processed
BATCH_SIZE = 200             # events between two publishes, so a backlog cannot postpone the timers
TICK_S = 1.0
IO_INTERVAL_S = 1.0
PRUNE_INTERVAL_S = 300.0
IO_JOIN_S = 30.0             # longer than one request in flight (connect 3 s, then 10 s per read or write)
_PUT_WAIT_S = 0.2
_LOG_EVERY = 1000


class Adapter(Protocol):
    def events(self) -> Iterator[HostEvent]:
        """A blocking stream of normalized events for this endpoint. It should not end while the sensor is alive.

        An adapter may also have ``losses() -> Mapping[str, int]``: counts of sensor records that did not become an event.
        They are logged under ``data_loss`` and must hold fixed names only."""


def route_addresses(server_url: str) -> tuple[str, ...]:
    """The local address(es) this host would use to reach the server. Connecting a UDP socket only selects a route: no
    packet is sent (a host NAME is still resolved). Loopback, link-local and unspecified addresses are left out. A host
    with several networks may reach the server over another one than the monitored one: set ``NEXUS_HOST_IPS`` then."""
    parts = urlsplit(server_url)
    try:
        port = parts.port or (443 if parts.scheme == "https" else 80)
        targets = socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_DGRAM)
    except (OSError, ValueError):
        return ()
    found: list[str] = []
    for family, kind, protocol, _, address in targets:
        try:
            with socket.socket(family, kind, protocol) as probe:
                probe.connect(address)
                local = str(probe.getsockname()[0]).split("%")[0]
        except OSError:
            continue
        if usable_host_ip(local):
            normal = str(ipaddress.ip_address(local))
            if normal not in found:
                found.append(normal)
    return tuple(found)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Agent:
    """One endpoint agent. Construct, then ``run()`` once. ``stop()`` is safe from another thread or a signal handler;
    every other method belongs to the loop thread."""

    def __init__(self, adapter: Adapter, config: AgentConfig, *, rules: RuleSet | None = None, client: Any = None,
                 ip_addresses: Callable[[], Sequence[str]] | None = None, clock: Callable[[], datetime] = _utc_now,
                 queue_size: int = QUEUE_SIZE, tick_interval_s: float = TICK_S,
                 io_interval_s: float = IO_INTERVAL_S) -> None:
        """``rules``, ``client`` and ``ip_addresses`` replace what the configuration would build (tests, evaluation).
        Fails closed before anything runs: unusable rules or an unopenable store raise here."""
        if queue_size < 1:
            raise ValueError("queue_size must be at least 1")
        if rules is None:
            if config.rules_dir is None:
                raise ConfigError("NEXUS_RULES_DIR is not set")
            rules = load_rules(config.rules_dir)
        self.config = config
        self.adapter = adapter
        self._clock = clock
        self._tick_s = tick_interval_s
        self._io_s = io_interval_s
        self.engine = RuleEngine(rules, endpoint_id=config.endpoint_id, clock=clock, strict=True)
        self.store = open_store(config)
        try:
            self.graph = ProcessGraph(clock=clock)
            self.builder = IncidentBuilder(self.engine, os=config.os_name, id_factory=self.store.new_incident_id,
                                           clock=clock, strict=False)
            self.publisher = Publisher(self.builder, self.store)
            self._owns_client = client is None
            self._client = build_client(config) if client is None else client
            self._deliverer = Deliverer(self.store, self._client, config.server_url, config.token, max_per_tick=1)
            self._offset = ClockOffset()
            self._telemetry = Telemetry(self.store, delivery_totals=lambda: self._deliverer.totals,
                                        paused_until_ms=lambda: self._deliverer.paused_until_ms,
                                        builder_stats=self.builder.stats, runtime_losses=self._losses)
            if ip_addresses is None:
                ip_addresses = ((lambda: config.host_ips) if config.host_ips
                                else (lambda: route_addresses(config.server_url)))
            self._heartbeat = HeartbeatSender(self._client, config, health=self._telemetry.tick, offset=self._offset,
                                              ip_addresses=ip_addresses)
        except BaseException:
            self.store.close()
            raise
        self._queue: queue.Queue[HostEvent] = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event()
        self._sensor_down = threading.Event()
        self._reader = threading.Thread(target=self._read, name="nexus-reader", daemon=True)
        self._io = threading.Thread(target=self._serve, name="nexus-io", daemon=True)
        self._counters: Counter[str] = Counter()          # every key has one writing thread
        self._reported_stalls = 0
        self._prune_due = time.monotonic() + PRUNE_INTERVAL_S
        self._started = False
        self._closed = False

    # ------------------------------------------------------------------ loop thread
    def run(self) -> None:
        """Start the reader and I/O threads and process events until ``stop()``. Always ends with ``close()``."""
        if self._started or self._closed:
            raise RuntimeError("an Agent runs once")
        self._started = True
        try:
            self._io.start()
            self._reader.start()
            due = time.monotonic()
            while not self._stop.is_set():
                batch = self._take(max(0.0, due - time.monotonic()))
                if batch:
                    self.on_events(batch)
                if time.monotonic() >= due:
                    self.tick(self._clock())
                    due = time.monotonic() + self._tick_s
        finally:
            self.close()

    def stop(self) -> None:
        self._stop.set()

    def on_events(self, events: Iterable[HostEvent]) -> None:
        for event in events:
            try:
                try:
                    self.graph.apply(event)
                except ValueError:
                    self._count("events_rejected", "an event was refused by the process graph")
                    continue
                self.builder.process(self.graph, event, self.engine.evaluate(self.graph, event))
                self._counters["events_processed"] += 1
            except MemoryError:
                raise
            except Exception as exc:  # noqa: BLE001 - one event must not end detection
                self._count("event_errors", f"an event could not be processed ({type(exc).__name__})")
        self._publish()

    def tick(self, now: datetime) -> None:
        """``publish()`` closes due windows by the builder's own clock (the ``clock`` given to the constructor)."""
        self._publish()
        if time.monotonic() >= self._prune_due:
            self._prune_due = time.monotonic() + PRUNE_INTERVAL_S
            try:
                self.store.prune()
            except MemoryError:
                raise
            except Exception as exc:  # noqa: BLE001 - retried at the next interval
                self._count("prune_errors", f"the store could not be pruned ({type(exc).__name__})")
            log.info("agent counters: %s", dict(self._counters))

    def stats(self) -> RuntimeStats:
        return RuntimeStats(store=self.store.stats(), builder=self.builder.stats(),
                            clock_offset_ms=self._offset.value(), last_success_ms=self._telemetry.last_success_ms)

    def counters(self) -> Mapping[str, int]:
        """The runtime's own counts: events_processed, events_rejected, event_errors, reader_stalls, *_errors."""
        return MappingProxyType(dict(self._counters))

    def _losses(self) -> dict[str, int]:
        """For the telemetry line (I/O thread): events refused or failed here, and the adapter's own counts."""
        own = {name: self._counters[name] for name in ("events_rejected", "event_errors")}
        adapter_losses = getattr(self.adapter, "losses", None)
        return {**(adapter_losses() if adapter_losses is not None else {}), **own}

    def close(self) -> None:
        """Stop and join the I/O thread, process what was already read, publish, close the store. Idempotent. Open
        incidents are abandoned as they are: their last persisted version is delivered by the next run."""
        if self._closed:
            return
        self._closed = True
        self._stop.set()
        if self._io.is_alive():
            self._io.join(IO_JOIN_S)
        try:
            self.on_events(self._drain(self._queue.qsize()))
        finally:
            self.store.close()
            if self._owns_client and not self._io.is_alive():
                self._client.close()

    def _publish(self) -> None:
        try:
            self.publisher.publish()
        except MemoryError:
            raise
        except Exception as exc:  # noqa: BLE001 - pending versions stay in the builder and are retried
            self._count("publish_errors", f"publishing failed ({type(exc).__name__})")

    def _take(self, wait_s: float) -> list[HostEvent]:
        try:
            first = self._queue.get(timeout=wait_s) if wait_s > 0 else self._queue.get_nowait()
        except queue.Empty:
            return []
        return [first, *self._drain(BATCH_SIZE - 1)]

    def _drain(self, limit: int) -> list[HostEvent]:
        taken: list[HostEvent] = []
        while len(taken) < limit:
            try:
                taken.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return taken

    def _count(self, name: str, why: str) -> None:
        self._counters[name] += 1
        if self._counters[name] == 1 or self._counters[name] % _LOG_EVERY == 0:
            log.warning("%s: %s (%d so far)", name, why, self._counters[name])

    # ------------------------------------------------------------------ reader thread
    def _read(self) -> None:
        why = "ended"
        try:
            for event in self.adapter.events():
                if not self._offer(event):
                    return
        except Exception as exc:  # noqa: BLE001 - reported to the server instead of dying silently
            why = f"failed ({type(exc).__name__})"
        if not self._stop.is_set():
            self._sensor_down.set()
            log.error("the sensor event stream %s: no further events will be seen until the agent restarts", why)

    def _offer(self, event: HostEvent) -> bool:
        """Queue one event, waiting while the queue is full. False when the agent is stopping."""
        stalled = False
        while not self._stop.is_set():
            try:
                self._queue.put(event, timeout=_PUT_WAIT_S)
                return True
            except queue.Full:
                if not stalled:
                    stalled = True
                    self._count("reader_stalls", "the event queue is full, the sensor reader is waiting")
        return False

    # ------------------------------------------------------------------ I/O thread
    def _serve(self) -> None:
        while not self._stop.is_set():
            if not self._io_step():
                self._stop.wait(self._io_s)

    def _io_step(self) -> bool:
        """One delivery request, telemetry, then a heartbeat if one is due. True when something was delivered."""
        delivered = False
        try:
            delivered = bool(self._deliverer.tick().delivered)
        except Exception as exc:  # noqa: BLE001 - the heartbeat must still run
            self._count("delivery_errors", f"delivery failed ({type(exc).__name__})")
        try:
            self._telemetry.tick()
        except Exception as exc:  # noqa: BLE001
            self._count("telemetry_errors", f"telemetry failed ({type(exc).__name__})")
        try:
            stalls = self._counters["reader_stalls"]
            if self._sensor_down.is_set():
                status = "down"
            elif stalls != self._reported_stalls or self._queue.full():
                status = "degraded"
            else:
                status = "ok"
            self._heartbeat.set_sensor(sensor_status=status)     # events_per_minute, dropped_events: no real counters
            if self._heartbeat.tick().ok:
                self._reported_stalls = stalls
        except Exception as exc:  # noqa: BLE001
            self._count("heartbeat_errors", f"the heartbeat failed ({type(exc).__name__})")
        return delivered
