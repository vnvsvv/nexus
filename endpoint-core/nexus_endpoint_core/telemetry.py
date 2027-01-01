"""A5-2 ``Telemetry``: ``StoreStats`` and the delivery counters as JSON log lines, and the heartbeat's status mapping.

A line is logged every 60 s and at once when the state changes. The four accounting categories stay separate:
``delivery_failures`` (recoverable), ``quarantine`` (recoverable by requeue), ``rejection`` (the server will not take it; the
bytes are kept) and ``data_loss``. Counts and fixed codes only: no token, URL, id or incident content.

``sensor_status`` is ``degraded`` while any reason holds: a refused persist in the last 5 min, pending above 80 % of a cap,
no successful delivery for 10 min while rows wait, quarantined or corrupt rows, a store moved aside by this run, or a physical
size above 150 % of the logical cap.

Call ``tick()`` about once a second from ONE thread (the one that runs delivery and the heartbeat).
"""
from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .incident import BuilderStats
from .store import IncidentStore, StoreError, StoreStats

log = logging.getLogger(__name__)

LOG_PERIOD_S = 60.0
REFUSAL_MEMORY_S = 300.0
STALL_S = 600.0
PENDING_FRACTION = 0.8
PHYSICAL_FACTOR = 1.5
_BUILDER_LOSS = ("matches_unrepresentable", "matches_unserializable", "matches_dropped_capacity", "repeats_unsupported",
                 "repeats_orphaned", "connections_omitted", "context_truncated", "context_rejected", "evidence_truncated",
                 "nodes_truncated", "build_errors", "suppression_records_lost")


@dataclass(frozen=True)
class HealthReport:
    sensor_status: str                      # "ok" | "degraded" (the adapter adds "down")
    outbox_depth: int | None                # pending rows; None when the store cannot be read
    reasons: tuple[str, ...] = ()


class Telemetry:
    """``delivery_totals`` and ``paused_until_ms`` come from the ``Deliverer``; ``builder_stats`` from the builder;
    ``runtime_losses`` from the agent (events it refused or failed on, and what its adapter lost)."""

    def __init__(self, store: IncidentStore, *, delivery_totals: Callable[[], dict[str, int]] | None = None,
                 paused_until_ms: Callable[[], int] | None = None, builder_stats: Callable[[], BuilderStats] | None = None,
                 runtime_losses: Callable[[], Mapping[str, int]] | None = None,
                 clock_ms: Callable[[], int] | None = None, monotonic: Callable[[], float] | None = None) -> None:
        self.store = store
        self._totals = delivery_totals or (lambda: {})
        self._paused_until = paused_until_ms or (lambda: 0)
        self._builder_stats = builder_stats
        self._runtime_losses = runtime_losses
        self._clock_ms = clock_ms or (lambda: int(time.time() * 1000))
        self._monotonic = monotonic or time.monotonic
        self._refused_seen = 0
        self._refused_at: float | None = None
        self._delivered_seen = 0
        self._stalled_since: float | None = None
        self._logged_at: float | None = None
        self._signature: tuple[Any, ...] | None = None
        self.last_success_ms: int | None = None

    def tick(self) -> HealthReport:
        """Look, classify, log if due. Never raises for a store failure."""
        now = self._monotonic()
        try:
            stats = self.store.stats()
        except StoreError:
            report = HealthReport("degraded", None, ("store_unavailable",))
            self._log(now, (report.reasons,), {"sensor_status": "degraded", "reasons": list(report.reasons)}, True)
            return report
        totals = self._totals()
        delivered = sum(totals.get(k, 0) for k in ("stored", "duplicate", "stale"))
        succeeded = delivered > self._delivered_seen
        if succeeded:
            self._delivered_seen = delivered
            self.last_success_ms = self._clock_ms()
        if stats.pending == 0:
            self._stalled_since = None
        elif succeeded or self._stalled_since is None:
            self._stalled_since = now
        if stats.store_refused > self._refused_seen:
            self._refused_seen = stats.store_refused
            self._refused_at = now
        reasons = self._reasons(stats, now)
        status = "degraded" if reasons else "ok"
        builder = self._builder_stats() if self._builder_stats is not None else None
        losses = {k: getattr(builder, k) for k in _BUILDER_LOSS if getattr(builder, k)} if builder is not None else {}
        runtime = {k: n for k, n in self._runtime_losses().items() if n} if self._runtime_losses is not None else {}
        paused = self._clock_ms() < self._paused_until()
        record = {
            "sensor_status": status,
            "reasons": list(reasons),
            "outbox_depth": stats.pending,
            "delivery_failures": {"attempted": totals.get("attempted", 0), "transient": totals.get("transient", 0),
                                  "auth_paused": paused, "suspect_rows": stats.suspect_rows},
            "quarantine": {"quarantined": stats.quarantined},
            "rejection": {"rejected": stats.rejected},
            "data_loss": {"store_refused": stats.store_refused, "rejected_pruned": stats.rejected_pruned,
                          "corrupt_rows": stats.corrupt, "corrupt_files": stats.corrupt_files, "builder": losses,
                          **({"runtime": runtime} if runtime else {})},
            "store": {"rows": stats.rows, "delivered": stats.delivered, "acked_stale": stats.acked_stale,
                      "pending_bytes": stats.pending_bytes, "logical_bytes": stats.logical_bytes,
                      "physical_bytes": stats.physical_bytes, "export_failed": stats.export_failed},
        }
        # growing counters enter the signature as "any at all", so a full store does not log a line per tick
        signature = (reasons, paused, stats.quarantined, stats.rejected, stats.corrupt, stats.corrupt_files,
                     bool(stats.store_refused), bool(stats.rejected_pruned), bool(stats.export_failed), tuple(losses),
                     tuple(sorted(runtime)))
        self._log(now, signature, record, bool(reasons))
        return HealthReport(status, stats.pending, reasons)

    def _reasons(self, stats: StoreStats, now: float) -> tuple[str, ...]:
        limits = self.store.limits
        found = []
        if self._refused_at is not None and now - self._refused_at <= REFUSAL_MEMORY_S:
            found.append("store_refused_recently")
        if (stats.pending > PENDING_FRACTION * limits.max_pending_rows
                or stats.pending_bytes > PENDING_FRACTION * limits.max_pending_bytes):
            found.append("pending_above_80_percent")
        if self._stalled_since is not None and now - self._stalled_since > STALL_S:
            found.append("no_delivery_for_10_minutes")
        if stats.quarantined:
            found.append("quarantined_rows")
        if stats.corrupt:
            found.append("corrupt_rows")
        if stats.corrupt_files:
            found.append("store_moved_aside")
        if stats.physical_bytes > PHYSICAL_FACTOR * limits.max_logical_bytes:
            found.append("store_oversize")
        return tuple(found)

    def _log(self, now: float, signature: tuple[Any, ...], record: dict[str, Any], degraded: bool) -> None:
        if signature == self._signature and self._logged_at is not None and now - self._logged_at < LOG_PERIOD_S:
            return
        self._signature, self._logged_at = signature, now
        log.log(logging.WARNING if degraded else logging.INFO, "%s",
                json.dumps({"event": "endpoint_telemetry", **record}, sort_keys=True))
