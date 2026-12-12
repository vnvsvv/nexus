"""A5-1 Publisher with the REAL builder: the durable boundary ``flush -> persist (COMMIT) -> ack`` (T1), identity across a
restart (T4), logical bounds and backpressure (T8).

Harness U (temp SQLite). Faults are injected at the SQLite connection: a TEMP trigger for an insert that fails, a proxy for a
COMMIT that fails or that fails after it succeeded. Stand-in builders (``StandIn``) are used only where the real builder cannot
be made to misbehave (a strict flush error, different bytes for one version); they are labelled where used."""
from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timezone

import pytest
from a5_support import (ENDPOINT, ROOT, Clock, advance_to_closed, fake_version, incident_id, l1_publish, late_addition,
                        real_pipe, second_incident)
from nexus_contracts import validate_against_schema
from nexus_endpoint_core.incident import INCIDENT_ID, IncidentBuilderError, IncidentFlushError
from nexus_endpoint_core.publisher import Publisher
from nexus_endpoint_core.store import IncidentStore, StoreLimits
from test_incident_a4a import shipped  # noqa: F401 (fixture)


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def store(tmp_path, clock):
    with IncidentStore.open(tmp_path / "nexus.db", endpoint_id=ENDPOINT, clock_ms=clock) as opened:
        yield opened


def rows(store: IncidentStore) -> list[tuple]:
    return store._conn.execute("SELECT incident_id, version, status, sha256, document, state FROM incident_version "
                               "ORDER BY persisted_ms, incident_id, version").fetchall()


class Proxy:
    """A connection wrapper that fails ``COMMIT`` (``before``: the transaction stays open) or succeeds then raises (``after``)."""

    def __init__(self, real, mode: str) -> None:
        self.real, self.mode = real, mode

    def execute(self, sql, *args):
        if sql == "COMMIT":
            if self.mode == "before":
                raise sqlite3.OperationalError("disk I/O error")
            result = self.real.execute(sql, *args)
            raise sqlite3.OperationalError("injected after a successful COMMIT")
        return self.real.execute(sql, *args)

    def __getattr__(self, name):
        return getattr(self.real, name)


def two_pending(shipped, store):  # noqa: F811
    """Two incidents with a frozen, unacknowledged version each (a batch of two)."""
    pipe = real_pipe(shipped, store)
    second_incident(pipe)
    batch = pipe.builder.flush()
    assert len(batch) == 2 and batch[0].incident_id != batch[1].incident_id
    return pipe, batch


# ================================================================== T1: atomicity and ambiguous commit
def test_a_fault_on_the_second_insert_leaves_no_row_of_the_batch_and_no_ack_then_the_retry_acks_the_same_bytes(store, shipped):  # noqa: F811
    pipe, frozen = two_pending(shipped, store)
    publisher = Publisher(pipe.builder, store)
    store._conn.execute("CREATE TEMP TRIGGER boom BEFORE INSERT ON incident_version "
                        "WHEN (SELECT COUNT(*) FROM incident_version) >= 1 BEGIN SELECT RAISE(ABORT, 'second insert fails'); END")
    failed = publisher.publish()
    assert (failed.flushed, failed.store_errors, failed.acked) == (2, 2, 0)
    assert rows(store) == [] and pipe.builder.stats().versions_acked == 0     # all or nothing, and no ack
    store._conn.execute("DROP TRIGGER boom")
    assert pipe.builder.flush() == frozen                                      # the same frozen versions come back
    ok = publisher.publish()
    assert (ok.inserted, ok.acked) == (2, 2)
    assert [(r[0], r[1], bytes(r[4])) for r in rows(store)] == [(p.incident_id, p.version, p.document) for p in frozen]


def test_a_failed_commit_leaves_no_row_and_no_ack(store, shipped):  # noqa: F811
    pipe, frozen = two_pending(shipped, store)
    publisher = Publisher(pipe.builder, store)
    real = store._conn
    store._conn = Proxy(real, "before")
    failed = publisher.publish()
    store._conn = real
    assert (failed.store_errors, failed.acked, failed.inserted) == (2, 0, 0)
    assert rows(store) == [] and not real.in_transaction and pipe.builder.stats().versions_acked == 0
    assert publisher.publish().acked == 2


def test_an_exception_after_a_successful_commit_gives_no_ack_and_the_resubmission_is_a_no_op_that_acks(store, shipped):  # noqa: F811
    pipe, frozen = two_pending(shipped, store)
    publisher = Publisher(pipe.builder, store)
    real = store._conn
    store._conn = Proxy(real, "after")
    ambiguous = publisher.publish()
    store._conn = real
    assert (ambiguous.store_errors, ambiguous.acked) == (2, 0) and pipe.builder.stats().versions_acked == 0
    assert len(rows(store)) == 2                                               # the COMMIT did succeed
    assert pipe.builder.flush() == frozen                                      # the builder returns the SAME frozen versions
    again = publisher.publish()
    assert (again.inserted, again.acked) == (0, 2)                             # no-op re-submission, then the acknowledgements
    assert pipe.builder.stats().versions_acked == 2 and len(rows(store)) == 2
    assert publisher.publish().flushed == 0                                    # nothing is left to publish


def test_every_ack_happens_after_its_row_is_durably_in_the_store_with_equal_bytes(store, shipped):  # noqa: F811
    pipe, frozen = two_pending(shipped, store)
    publisher = Publisher(pipe.builder, store)
    seen = []
    real_ack = pipe.builder.ack

    def checking_ack(pending):
        row = store._conn.execute("SELECT document FROM incident_version WHERE incident_id=? AND version=?",
                                  (pending.incident_id, pending.version)).fetchone()
        seen.append(row is not None and bytes(row[0]) == pending.document and not store._conn.in_transaction)
        real_ack(pending)

    pipe.builder.ack = checking_ack
    assert publisher.publish().acked == 2
    assert seen == [True, True]


def test_the_publisher_never_raises_for_a_store_failure_and_does_not_ack(store, shipped):  # noqa: F811
    pipe = real_pipe(shipped, store)
    publisher = Publisher(pipe.builder, store)
    store.close()
    result = publisher.publish()
    assert (result.flushed, result.store_errors, result.acked) == (1, 1, 0)
    assert pipe.builder.stats().versions_acked == 0


def test_a_batch_refused_by_a_limit_is_judged_per_version_so_one_oversized_version_does_not_hold_back_the_others(tmp_path, shipped):  # noqa: F811
    with IncidentStore.open(tmp_path / "probe.db", endpoint_id=ENDPOINT) as probe:
        _, batch = two_pending(shipped, probe)
    small, large = sorted(batch, key=lambda p: len(p.document))
    assert len(small.document) < len(large.document)
    limits = StoreLimits(max_document_bytes=(len(small.document) + len(large.document)) // 2)
    with IncidentStore.open(tmp_path / "nexus.db", limits, endpoint_id=ENDPOINT) as store:
        pipe, frozen = two_pending(shipped, store)
        result = Publisher(pipe.builder, store).publish()
        assert (result.refused, result.acked, result.inserted) == (1, 1, 1)
        fits = {p.incident_id for p in frozen if len(p.document) <= limits.max_document_bytes}
        assert len(fits) == 1 and {r[0] for r in rows(store)} == fits         # the version that fits is durable and acknowledged
        assert pipe.builder.stats().versions_acked == 1 and store.stats().store_refused >= 1


# ---- stand-in builders, for what the real builder cannot be made to do (labelled)
class StandIn:
    """STAND-IN builder: returns what it is told, records acks. Only the Publisher's contract is exercised."""

    endpoint_id = ENDPOINT

    def __init__(self, *rounds, error: IncidentFlushError | None = None) -> None:
        self.rounds, self.error, self.acked = list(rounds), error, []

    def flush(self):
        if self.error is not None:
            raise self.error
        return tuple(self.rounds.pop(0)) if self.rounds else ()

    def ack(self, pending) -> None:
        self.acked.append(pending)


def test_a_strict_flush_error_is_raised_only_after_the_available_versions_were_persisted_and_acked(store):
    a, b = fake_version(incident_id(1), 1), fake_version(incident_id(2), 1)
    error = IncidentFlushError("one incident could not be frozen", pending=(a, b), failed=(incident_id(3),))
    builder = StandIn(error=error)
    with pytest.raises(IncidentFlushError):
        Publisher(builder, store).publish()
    assert builder.acked == [a, b] and len(rows(store)) == 2


def test_different_bytes_for_an_existing_version_are_never_stored_or_acknowledged(store, caplog):
    """The builder never does this (the same frozen version is returned until acknowledged); the Publisher must still refuse."""
    builder = StandIn([fake_version(tag="a")], [fake_version(tag="b")])
    publisher = Publisher(builder, store)
    assert publisher.publish().acked == 1
    with caplog.at_level(logging.ERROR):
        result = publisher.publish()
    assert (result.immutable_violations, result.acked) == (1, 0) and len(builder.acked) == 1
    assert "different bytes" in caplog.text


def test_an_ack_the_builder_refuses_is_counted_and_the_batch_is_still_resolved(store):
    class Refusing(StandIn):
        def ack(self, pending):
            raise IncidentBuilderError("not the current pending version")

    version = fake_version()
    result = Publisher(Refusing([version]), store).publish()
    assert (result.inserted, result.acked, result.ack_errors) == (1, 0, 1)
    assert version_key(version) not in store._unresolved


def version_key(v):
    return (v.incident_id, v.version)


def test_the_publisher_needs_a_builder_and_a_store_of_the_same_endpoint(store):
    other = StandIn()
    other.endpoint_id = "windows-vm-01"
    with pytest.raises(ValueError):
        Publisher(other, store)


# ================================================================== T4: restart and identity
def test_a_new_builder_after_a_restart_gets_fresh_128_bit_ids_and_the_persisted_versions_stay(tmp_path, clock, shipped):  # noqa: F811
    path = tmp_path / "nexus.db"
    with IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock) as first:
        pipe = real_pipe(shipped, first)
        assert Publisher(pipe.builder, first).publish().acked == 1
        (before,) = rows(first)
    with IncidentStore.open(path, endpoint_id=ENDPOINT, clock_ms=clock) as second:      # the process restarted: the builder is empty
        assert rows(second) == [before] and second.stats().pending == 1               # persisted and delivery-ready, not continued
        pipe = real_pipe(shipped, second)
        assert Publisher(pipe.builder, second).publish().acked == 1
        ids = [r[0] for r in rows(second)]
        assert len(set(ids)) == 2 and all(INCIDENT_ID.fullmatch(i) for i in ids)
        assert all(i.split("-")[-1].isalnum() and len(i.split("-")[-1]) == 32 for i in ids)       # 128 random bits
        assert second.new_incident_id(datetime(2026, 11, 15, tzinfo=timezone.utc)) not in ids


# ================================================================== T8 with the real builder: backpressure
def test_a_full_store_refuses_without_ack_the_builder_keeps_the_version_and_it_is_counted(tmp_path, shipped):  # noqa: F811
    limits = StoreLimits(max_pending_rows=1)
    with IncidentStore.open(tmp_path / "nexus.db", limits, endpoint_id=ENDPOINT) as store:
        pipe = real_pipe(shipped, store)
        publisher = Publisher(pipe.builder, store)
        assert publisher.publish().acked == 1                                  # v1 fills the single pending slot
        advance_to_closed(pipe)
        (frozen,) = pipe.builder.flush()
        for _ in range(3):
            refused = publisher.publish()
            assert (refused.refused, refused.acked) == (1, 0)
            assert pipe.builder.flush() == (frozen,)                           # the builder keeps the SAME frozen version
        late_addition(pipe)
        assert pipe.builder.flush() == (frozen,)                               # newer content waits behind the frozen version
        assert store.stats().store_refused == 3 and pipe.builder.stats().versions_acked == 1
        assert store.stats().pending == 1 and store.stats().rows == 1


def test_the_l1_contract_fixture_events_leave_one_incident_with_the_gateway_tuple(store, shipped):  # noqa: F811
    """The endpoint half of T14 (no database needed): what the correlator will be given."""
    (document,) = l1_publish(shipped, store)
    assert validate_against_schema("incident", document) == []
    gateway = json.loads((ROOT / "contracts" / "fixtures" / "gateway_connection_example.json").read_text(encoding="utf-8"))
    (connection,) = document["connections"]
    assert ((connection["src_ip"], connection["src_port"], connection["dst_ip"], connection["dst_port"])
            == (gateway["orig_src_ip"], gateway["orig_src_port"], gateway["orig_dst_ip"], gateway["orig_dst_port"]))
