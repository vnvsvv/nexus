"""A5-1 ``Publisher``: the only caller of ``IncidentBuilder.ack``.

    builder.flush()  ->  store.persist(batch)  [one transaction, COMMIT]  ->  builder.ack(each)  ->  store.resolve(batch)

``ack`` means "these exact bytes are durably recorded by a store that will deliver them", not "the server has them". Any
failure (limit, I/O, ambiguous commit) means no ack; the builder keeps the same frozen version and the next ``publish()``
submits it again, which is a no-op if the earlier COMMIT in fact succeeded. ``publish()`` never raises for ``StoreFull`` or
``StoreError``: the loss is counted and logged, never silent. The builder itself does no I/O.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass

from .incident import IncidentBuilder, IncidentBuilderError, IncidentFlushError, PendingVersion
from .store import ImmutableViolation, IncidentStore, StoreError, StoreFull

log = logging.getLogger(__name__)


@dataclass(frozen=True)
class PublishResult:
    flushed: int = 0                 # versions the builder returned
    inserted: int = 0                # rows newly written (a resubmission is a no-op and not counted)
    acked: int = 0
    refused: int = 0                 # not persisted: a logical limit (StoreFull); the builder keeps them
    store_errors: int = 0            # not persisted: I/O, busy, invalid input; the builder keeps them
    immutable_violations: int = 0    # not persisted: different bytes for an existing (incident_id, version) - an alarm
    ack_errors: int = 0              # persisted, but the builder refused the ack (it is not the current pending version)


class Publisher:
    def __init__(self, builder: IncidentBuilder, store: IncidentStore) -> None:
        if builder.endpoint_id != store.endpoint_id:
            raise ValueError("the builder and the store belong to different endpoints")
        self.builder = builder
        self.store = store

    def publish(self) -> PublishResult:
        """One round. In strict mode an ``IncidentFlushError`` is re-raised after the versions that were frozen have been
        persisted and acknowledged (one failing incident never hides the others' versions)."""
        flush_error: IncidentFlushError | None = None
        try:
            batch = list(self.builder.flush())
        except IncidentFlushError as exc:
            batch, flush_error = list(exc.pending), exc
        counts = {"inserted": 0, "refused": 0, "store_errors": 0, "immutable_violations": 0, "acked": 0, "ack_errors": 0}
        persisted = self._persist(batch, counts) if batch else []
        try:
            for pending in persisted:
                try:
                    self.builder.ack(pending)
                    counts["acked"] += 1
                except IncidentBuilderError:
                    counts["ack_errors"] += 1
                    log.error("incident builder refused the acknowledgement of a persisted version")
        finally:
            self.store.resolve(persisted)
        if flush_error is not None:
            raise flush_error
        return PublishResult(flushed=len(batch), **counts)

    def _persist(self, batch: list[PendingVersion], counts: dict[str, int]) -> list[PendingVersion]:
        """The versions that are durable. One batch is one transaction; when a limit or a conflict refuses it, every version
        is judged on its own so that one version that can never fit does not hold back the others."""
        try:
            counts["inserted"] += self.store.persist(batch)
            return batch
        except (StoreFull, ImmutableViolation) as exc:
            if len(batch) == 1:
                self._count(exc, counts)
                return []
        except StoreError:
            counts["store_errors"] += len(batch)
            log.error("incident store failed; nothing was acknowledged")
            return []
        durable: list[PendingVersion] = []
        for pending in batch:
            try:
                counts["inserted"] += self.store.persist([pending])
                durable.append(pending)
            except (StoreFull, ImmutableViolation, StoreError) as exc:
                self._count(exc, counts)
        return durable

    @staticmethod
    def _count(exc: StoreError, counts: dict[str, int]) -> None:
        if isinstance(exc, ImmutableViolation):
            counts["immutable_violations"] += 1
            log.error("an incident version was resubmitted with different bytes; it was not stored or acknowledged")
        elif isinstance(exc, StoreFull):
            counts["refused"] += 1
        else:
            counts["store_errors"] += 1
