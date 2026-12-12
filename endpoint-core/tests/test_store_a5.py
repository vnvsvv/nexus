"""A5-1 store: ownership and open classification (T10), immutable bytes (T2), logical bounds, pruning and retention of
unresolved acknowledgements (T8), the evaluation export (T9), identity (T4, id part), migrations scaffold.

Harness U: temp SQLite files, no network. Synthetic documents (``fake_version``) are labelled as such; the export test against
the recorder uses real builder versions. Fault injection is synthetic: it stands in for I/O errors this host cannot produce."""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest
from a5_support import ENDPOINT, Clock, advance_to_closed, fake_version, incident_id, real_pipe
from nexus_endpoint_core import recorder as rec
from nexus_endpoint_core import store as store_module
from nexus_endpoint_core.incident import INCIDENT_ID, IncidentLimits
from nexus_endpoint_core.publisher import Publisher
from nexus_endpoint_core.store import (APPLICATION_ID, ImmutableViolation, IncidentStore, StoreCorrupt, StoreError, StoreFull,
                                       StoreIncompatible, StoreIOError, StoreLimits, StoreLocked)
from test_incident_a4a import scan, shipped  # noqa: F401 (fixture)
from test_incident_a4b_b import threshold_pipe


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot(directory: Path) -> dict[str, str]:
    """name -> sha256 of every file except the lock file (which every open creates)."""
    return {p.name: sha(p) for p in sorted(directory.iterdir()) if p.is_file() and not p.name.endswith(".lock")}


@pytest.fixture
def db(tmp_path) -> Path:
    return tmp_path / "data" / "nexus.db"


@pytest.fixture
def clock() -> Clock:
    return Clock()


def open_store(path: Path, clock: Clock | None = None, **kw) -> IncidentStore:
    kw.setdefault("endpoint_id", ENDPOINT)
    if clock is not None:
        kw["clock_ms"] = clock
    return IncidentStore.open(path, **kw)


def deliver(store: IncidentStore, clock: Clock) -> list:
    rows = store.due(clock() + 10**9, 100)
    for row in rows:
        store.record_delivered(row, "stored")
    return rows


# ================================================================== schema and pragmas
def test_a_new_store_has_the_agreed_schema_and_pragmas(db):
    with open_store(db) as store:
        q = lambda sql: store._conn.execute(sql).fetchone()[0]  # noqa: E731
        assert q("PRAGMA application_id") == APPLICATION_ID == 0x4E585331 and q("PRAGMA user_version") == 1
        assert q("PRAGMA journal_mode") == "wal" and q("PRAGMA synchronous") == 2 and q("PRAGMA foreign_keys") == 1
        assert q("PRAGMA locking_mode") == "exclusive" and q("PRAGMA auto_vacuum") == 2 and q("PRAGMA busy_timeout") == 5000
        meta = dict(store._conn.execute("SELECT key, value FROM meta").fetchall())
        assert meta["endpoint_id"] == ENDPOINT and meta["schema"] == "1" and meta["success_seq"] == "0" and meta["store_id"]
        assert store.stats().rows == 0


def test_the_store_limits_are_validated():
    assert StoreLimits().max_rows == 2000
    for bad in ({"max_rows": 0}, {"max_pending_rows": -1}, {"max_document_bytes": True}, {"keep_delivered_s": -1},
                {"keep_rejected_rows": -1}):
        with pytest.raises(ValueError):
            StoreLimits(**bad)


# ================================================================== T10: ownership and open classification
def test_a_second_open_of_the_same_path_is_refused_and_a_closed_store_can_be_reopened(db):
    first = open_store(db)
    first.persist([fake_version()])
    with pytest.raises(StoreLocked):
        open_store(db)
    assert first.stats().rows == 1                                            # the owner is unaffected
    first.close()
    first.close()                                                             # idempotent
    with open_store(db) as again:
        assert again.stats().rows == 1
    with pytest.raises(StoreError, match="closed"):
        first.stats()


def test_a_failed_open_releases_the_lock(db):
    with open_store(db):
        pass
    with pytest.raises(StoreIncompatible):
        open_store(db, endpoint_id="another-endpoint")
    with open_store(db):                                                      # the lock was released by the failed open
        pass


def test_the_wrong_endpoint_foreign_application_and_newer_schema_refuse_and_leave_every_byte_alone(db, tmp_path):
    with open_store(db) as store:
        store.persist([fake_version()])
    before = snapshot(db.parent)
    with pytest.raises(StoreIncompatible) as wrong:
        open_store(db, endpoint_id="windows-vm-01")
    assert wrong.value.code == "endpoint_mismatch" and snapshot(db.parent) == before

    conn = sqlite3.connect(db)                                                # a NEXUS file from the future
    conn.execute("PRAGMA user_version=2")
    conn.close()
    before = snapshot(db.parent)
    with pytest.raises(StoreIncompatible) as newer:
        open_store(db)
    assert newer.value.code == "newer_schema" and snapshot(db.parent) == before

    foreign = tmp_path / "foreign" / "other.db"                               # somebody else's database (rollback journal)
    foreign.parent.mkdir()
    conn = sqlite3.connect(foreign)
    conn.execute("CREATE TABLE x(a)")
    conn.execute("INSERT INTO x VALUES (1)")
    conn.commit()
    conn.close()
    before = snapshot(foreign.parent)
    with pytest.raises(StoreIncompatible) as other:
        open_store(foreign)
    assert other.value.code == "foreign_database" and snapshot(foreign.parent) == before    # not even switched to WAL
    conn = sqlite3.connect(foreign)
    conn.execute("PRAGMA application_id=1234")
    conn.close()
    with pytest.raises(StoreIncompatible):
        open_store(foreign)


@pytest.mark.parametrize("code, name", [(14, "cantopen"), (8, "readonly"), (10, "ioerr"), (5, "busy"), (3, "perm"), (13, "full")])
def test_inaccessible_or_failing_storage_refuses_and_never_replaces_the_file(db, monkeypatch, code, name):
    """SYNTHETIC fault injection (this host cannot produce every one of these): the driver raises the given primary result code
    on the first statement. The original file set must be untouched and no quarantined set or replacement may appear."""
    with open_store(db) as store:
        store.persist([fake_version()])
    before = snapshot(db.parent)
    real_connect = sqlite3.connect

    class Failing:
        def __init__(self, conn):
            self._conn = conn

        def execute(self, sql, *args):
            if "application_id" in sql:
                exc = sqlite3.OperationalError("injected")
                exc.sqlite_errorcode = code
                raise exc
            return self._conn.execute(sql, *args)

        def __getattr__(self, attr):
            return getattr(self._conn, attr)

    monkeypatch.setattr(store_module.sqlite3, "connect", lambda *a, **k: Failing(real_connect(*a, **k)))
    with pytest.raises(StoreIOError):
        open_store(db)
    assert snapshot(db.parent) == before and not list(db.parent.glob("*.corrupt-*"))
    assert not db.with_name(db.name + ".quarantine").exists()


def test_a_garbage_file_is_quarantined_whole_and_a_fresh_store_starts(db):
    db.parent.mkdir(parents=True)
    garbage, old_wal = b"this is not a database " * 400, b"old wal frames " * 100
    db.write_bytes(garbage)
    db.with_name(db.name + "-wal").write_bytes(old_wal)
    with open_store(db) as store:
        assert store.stats().rows == 0 and store.stats().corrupt_files == 1
    (moved,) = db.parent.glob("nexus.db.corrupt-*")
    assert moved.read_bytes() == garbage                                      # kept, never deleted or altered
    (copy,) = db.parent.glob("nexus.db.preopen-*")                            # SQLite itself discards an invalid WAL on open:
    assert (copy / "nexus.db").read_bytes() == garbage and (copy / "nexus.db-wal").read_bytes() == old_wal   # the copy keeps it
    assert not db.with_name(db.name + ".quarantine").exists()


def damage_pages(path: Path) -> None:
    data = bytearray(path.read_bytes())
    for page in (3, 4, 5):
        data[(page - 1) * 4096:page * 4096] = b"\xff" * 4096
    path.write_bytes(data)


def populated(db: Path, rows: int = 30) -> None:
    with open_store(db) as store:
        for i in range(1, rows + 1):
            store.persist([fake_version(incident_id(i), 1, pad=300)])


def test_a_structurally_damaged_database_is_confirmed_corrupt_and_quarantined(db):
    populated(db)
    damage_pages(db)
    damaged = db.read_bytes()
    with open_store(db) as store:
        assert store.stats().rows == 0 and store.stats().corrupt_files == 1
    assert [p.read_bytes() for p in db.parent.glob("nexus.db.corrupt-*") if not p.name.endswith(("-wal", "-shm"))] == [damaged]


def test_on_corrupt_refuse_leaves_the_damaged_file_where_it_is(db):
    populated(db)
    damage_pages(db)
    before = snapshot(db.parent)
    with pytest.raises(StoreCorrupt):
        open_store(db, on_corrupt="refuse")
    assert snapshot(db.parent) == before and not list(db.parent.glob("*.corrupt-*"))


SET = {"": b"main file bytes " * 40, "-wal": b"old wal frames " * 100, "-shm": b"old shm " * 20, "-journal": b"old journal " * 30}


def full_set(db: Path) -> None:
    """A confirmed-corrupt file set with every sidecar present (so the move has four renames)."""
    db.parent.mkdir(parents=True, exist_ok=True)
    for suffix, data in SET.items():
        db.with_name(db.name + suffix).write_bytes(data)


def moved_set(db: Path) -> dict[str, bytes]:
    out = {}
    for p in db.parent.glob("nexus.db.corrupt-*"):
        suffix = next((s for s in ("-wal", "-shm", "-journal") if p.name.endswith(s)), "")
        out[suffix] = p.read_bytes()
    return out


@pytest.mark.parametrize("crash_after", [0, 1, 2, 3])
def test_a_crash_between_the_renames_of_a_quarantine_is_completed_by_the_next_open(db, monkeypatch, crash_after):
    """The hazard: the main file renamed away while its -wal stays behind, then a NEW database created beside the stale WAL
    (SQLite would replay the old frames into it). The marker is written first and every open completes it before it looks at
    anything; sidecars move before the main file, so 'no database but a WAL' never exists even mid-move."""
    full_set(db)

    class Crash(BaseException):
        pass

    real_rename, done = store_module._rename, []

    def dying(src, dst):
        if src == db:                                                         # the main file moves last: no sidecar is left
            assert not any(db.with_name(db.name + s).exists() for s in ("-wal", "-shm", "-journal"))
        if len(done) == crash_after:
            raise Crash()                                                     # the process dies here
        real_rename(src, dst)
        done.append(src.name)

    monkeypatch.setattr(store_module, "_rename", dying)
    with pytest.raises(Crash):
        IncidentStore._quarantine(db)
    marker = db.with_name(db.name + ".quarantine")
    assert marker.exists() and len(done) == crash_after
    monkeypatch.undo()                                                        # the restart
    with open_store(db) as store:
        assert store.stats().rows == 0 and store.stats().corrupt_files == 0
    assert moved_set(db) == SET                                               # all four files, bytes intact, in one named set
    assert not marker.exists()
    fresh_wal = db.with_name(db.name + "-wal")
    assert not fresh_wal.exists() or SET["-wal"] not in fresh_wal.read_bytes()   # nothing of the old WAL beside the new store


def test_a_failing_rename_refuses_instead_of_creating_a_replacement_and_a_later_open_completes(db, monkeypatch):
    full_set(db)
    monkeypatch.setattr(store_module, "_rename", lambda src, dst: (_ for _ in ()).throw(PermissionError("injected")))
    before = snapshot(db.parent)
    with pytest.raises(StoreIOError) as refused:
        IncidentStore._quarantine(db)
    assert refused.value.code == "quarantine_failed"
    with pytest.raises(StoreIOError):                                         # an open does not get past the pending move
        open_store(db)
    after = snapshot(db.parent)
    assert {k: v for k, v in after.items() if not k.endswith(".quarantine")} == before    # nothing replaced, nothing lost
    assert db.with_name(db.name + ".quarantine").exists()
    monkeypatch.undo()
    with open_store(db) as store:                                             # the fault is gone: the move completes
        assert store.stats().rows == 0
    assert moved_set(db) == SET


def test_a_wal_without_its_database_is_never_replayed_into_a_new_file(db):
    db.parent.mkdir(parents=True)
    db.with_name(db.name + "-wal").write_bytes(b"orphan wal " * 50)
    with pytest.raises(StoreIncompatible) as orphan:
        open_store(db)
    assert orphan.value.code == "orphan_sidecar"
    assert not db.exists() or db.stat().st_size == 0                          # no replacement database was started


def test_an_invalid_quarantine_marker_refuses(db):
    db.parent.mkdir(parents=True)
    db.with_name(db.name + ".quarantine").write_text('{"set": "../../etc"}')
    with pytest.raises(StoreIncompatible):
        open_store(db)


def test_a_crash_time_wal_is_copied_before_it_is_replayed_and_the_copy_is_removed_after_a_good_open(db, monkeypatch):
    with open_store(db) as store:
        store.persist([fake_version()])
    store = open_store(db)                                                    # a live store: its WAL holds the newest commit
    store.persist([fake_version(incident_id(2), 1)])
    crashed = db.parent / "crashed"
    crashed.mkdir()
    for suffix in ("", "-wal"):                                               # the file set as a crash would leave it
        (crashed / f"nexus.db{suffix}").write_bytes((db.parent / f"nexus.db{suffix}").read_bytes())
    store.close()
    assert (crashed / "nexus.db-wal").stat().st_size > 0
    made = []
    real = IncidentStore._inspect_and_preopen.__func__
    monkeypatch.setattr(IncidentStore, "_inspect_and_preopen", classmethod(lambda cls, path: made.append(real(cls, path)) or made[-1]))
    with open_store(crashed / "nexus.db") as copied:
        assert copied.stats().rows == 2                                       # the WAL was replayed on open
    assert len(made) == 1 and made[0] is not None and not made[0].exists()    # a copy was made first, removed after the good open
    assert not list(crashed.glob("nexus.db.preopen-*"))


def test_a_flipped_byte_in_a_document_marks_that_row_corrupt_and_it_is_never_sent_or_exported(db, tmp_path):
    good, bad = fake_version(incident_id(1), 1, tag="good"), fake_version(incident_id(2), 1, tag="bad")
    with open_store(db) as store:
        store.persist([good, bad])
    data = bytearray(db.read_bytes())
    at = data.index(bad.document)
    data[at + 10] ^= 0x01                                                     # one flipped bit inside the stored document
    db.write_bytes(data)
    with open_store(db) as store:                                             # the page structure is intact: it opens
        rows = store.due(10**15, 10)
        assert [r.incident_id for r in rows] == [good.incident_id]
        assert store.stats().corrupt == 1 and store.due(10**15, 10)[0].incident_id == good.incident_id
        report = store.export_versions(tmp_path / "out")
        assert (report.written, report.corrupt) == (1, 0)                     # corrupt rows are excluded from the default export
        assert not any(p.name.startswith(bad.incident_id.replace(":", "%3A")) for p in (tmp_path / "out").iterdir())
        assert store._conn.execute("SELECT state FROM incident_version WHERE incident_id=?", (bad.incident_id,)).fetchone()[0] == "corrupt"


# ================================================================== T2: immutable bytes
def test_the_same_version_twice_is_one_row_with_the_same_bytes(db):
    version = fake_version()
    with open_store(db) as store:
        assert store.persist([version]) == 1 and store.persist([version]) == 0
        ((count, digest, doc),) = store._conn.execute("SELECT COUNT(*), sha256, document FROM incident_version").fetchall()
        assert count == 1 and digest == hashlib.sha256(version.document).hexdigest() and bytes(doc) == version.document


def test_different_bytes_for_an_existing_version_abort_the_whole_batch_and_change_nothing(db):
    version = fake_version(tag="a")
    other = fake_version(incident_id(2), 1)
    with open_store(db) as store:
        store.persist([version])
        before = store._conn.execute("SELECT incident_id, version, sha256, document FROM incident_version").fetchall()
        with pytest.raises(ImmutableViolation):
            store.persist([other, fake_version(tag="b")])                    # the first item is new, the second conflicts
        assert store._conn.execute("SELECT incident_id, version, sha256, document FROM incident_version").fetchall() == before
        with pytest.raises(ImmutableViolation):
            store.persist([fake_version(tag="c"), fake_version(tag="d")])    # two different documents for one key in a batch
        assert store.stats().rows == 1


@pytest.mark.parametrize("column", ["incident_id", "version", "status", "fingerprint", "sha256", "document", "persisted_ms"])
def test_the_trigger_blocks_every_update_of_an_immutable_column(db, column):
    with open_store(db) as store:
        store.persist([fake_version()])
        value = {"version": 9, "persisted_ms": 1}.get(column, "x" if column != "status" else "closed")
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            store._conn.execute(f"UPDATE incident_version SET {column}=?", (value,))
        store._conn.execute("UPDATE incident_version SET attempts=5, state='pending'")        # delivery state stays writable


def test_the_document_must_describe_the_version_it_is_stored_under(db):
    with open_store(db) as store:
        broken = fake_version()
        for bad in (type(broken)(broken.incident_id, 2, "open", "fp", broken.document),                   # version differs
                    type(broken)(broken.incident_id, 1, "closed", "fp", broken.document),                 # status differs
                    type(broken)("other-ep:INC-1", 1, "open", "fp", broken.document),
                    type(broken)(broken.incident_id, 1, "open", "fp", b"not json")):
            with pytest.raises(StoreError, match="invalid_version"):
                store.persist([bad])
        assert store.stats().rows == 0
        wrong_endpoint = json.dumps({"endpoint_id": "elsewhere", "incident_id": broken.incident_id, "incident_version": 1,
                                     "status": "open"}).encode()
        with pytest.raises(StoreError):
            store.persist([type(broken)(broken.incident_id, 1, "open", "fp", wrong_endpoint)])


# ================================================================== identity (T4, id part)
def test_new_incident_ids_are_128_random_bits_and_schema_valid(db):
    when = datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc)
    with open_store(db) as store:
        ids = {store.new_incident_id(when) for _ in range(50)}
    assert len(ids) == 50
    for value in ids:
        assert INCIDENT_ID.fullmatch(value) and re.fullmatch(rf"{ENDPOINT}:INC-20261115T100000-[0-9a-f]{{32}}", value)


def test_the_store_id_factory_redraws_when_the_id_exists_in_the_retained_rows_and_forgets_pruned_ones(db, monkeypatch, clock):
    when = datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc)
    taken_hex, free_hex = "a" * 32, "b" * 32
    taken = f"{ENDPOINT}:INC-20261115T100000-{taken_hex}"
    with open_store(db, clock, limits=StoreLimits(keep_delivered_s=0)) as store:
        store.persist([fake_version(taken)])
        store.resolve([fake_version(taken)])
        draws = iter([taken_hex, taken_hex, free_hex])
        monkeypatch.setattr(store_module.secrets, "token_hex", lambda n: next(draws))
        assert store.new_incident_id(when).endswith(free_hex)                 # two collisions redrawn
        deliver(store, clock)
        clock.advance(1)
        assert store.prune() == 1                                             # the row is gone: its id is not remembered
        monkeypatch.setattr(store_module.secrets, "token_hex", lambda n: taken_hex)
        assert store.new_incident_id(when) == taken
        monkeypatch.setattr(store_module.secrets, "token_hex", lambda n: taken_hex)
        store.persist([fake_version(taken)])
        with pytest.raises(StoreError, match="id_exhausted"):
            store.new_incident_id(when)


def test_the_endpoint_id_must_fit_the_incident_id_pattern(db):
    for bad in ("Linux", "a b", "", "x:y", None):
        with pytest.raises(ValueError):
            IncidentStore.open(db, endpoint_id=bad)
    with pytest.raises(ValueError):
        IncidentStore.open(db, endpoint_id=ENDPOINT, on_corrupt="delete")


# ================================================================== T8: logical bounds, pruning, retention
DOC = len(fake_version(incident_id(1), 1, pad=100).document)                   # every padded test document has this size


def fill(store: IncidentStore, n: int, start: int = 1, **kw) -> list:
    versions = [fake_version(incident_id(start + i), 1, **kw) for i in range(n)]
    for v in versions:
        store.persist([v])
    store.resolve(versions)                                                    # as the Publisher does after its acknowledgements
    return versions


@pytest.mark.parametrize("limits, reason", [
    (dict(max_rows=3), "rows"), (dict(max_pending_rows=3), "pending_rows"),
    (dict(max_logical_bytes=3 * DOC + DOC // 2), "bytes"), (dict(max_pending_bytes=3 * DOC + DOC // 2), "pending_bytes")])
def test_every_logical_limit_refuses_the_batch_writes_nothing_and_counts(db, limits, reason):
    with open_store(db, limits=StoreLimits(**limits)) as store:
        fill(store, 3, pad=100)
        before = store._conn.execute("SELECT incident_id FROM incident_version ORDER BY 1").fetchall()
        with pytest.raises(StoreFull) as full:
            store.persist([fake_version(incident_id(10), 1, pad=100), fake_version(incident_id(11), 1, pad=100)])
        assert full.value.code == reason
        assert store._conn.execute("SELECT incident_id FROM incident_version ORDER BY 1").fetchall() == before
        assert store.stats().store_refused == 1 and store.stats().rows == 3


def test_a_document_over_the_size_limit_is_refused(db):
    with open_store(db, limits=StoreLimits(max_document_bytes=500)) as store:
        with pytest.raises(StoreFull) as full:
            store.persist([fake_version(pad=600)])
        assert full.value.code == "document_too_large" and store.stats().rows == 0


def test_pending_quarantined_and_corrupt_rows_are_never_pruned_even_when_the_store_is_full(db, clock):
    with open_store(db, clock, limits=StoreLimits(max_rows=4, keep_delivered_s=0, keep_rejected_rows=0)) as store:
        fill(store, 4)
        store._conn.execute("UPDATE incident_version SET state='quarantined' WHERE incident_id=?", (incident_id(1),))
        store._conn.execute("UPDATE incident_version SET state='corrupt' WHERE incident_id=?", (incident_id(2),))
        clock.advance(10**6)
        with pytest.raises(StoreFull):
            store.persist([fake_version(incident_id(9), 1)])
        assert store.prune() == 0 and store.stats().rows == 4 and store.stats().rejected_pruned == 0
        assert (store.stats().pending, store.stats().quarantined, store.stats().corrupt) == (2, 1, 1)


def test_delivered_rows_past_the_window_are_pruned_oldest_first_to_make_room_and_only_then(db, clock):
    with open_store(db, clock, limits=StoreLimits(max_rows=3, keep_delivered_s=3600)) as store:
        fill(store, 3)
        for i, version in enumerate((1, 2, 3)):                                # delivered at staggered times
            (row,) = [r for r in store.due(clock() + 10**9, 100) if r.incident_id == incident_id(version)]
            store.record_delivered(row, "stored")
            clock.advance(60)
        with pytest.raises(StoreFull):                                         # all delivered, but still inside the window
            store.persist([fake_version(incident_id(9), 1)])
        clock.advance(3600 - 100)                                              # now only the first is past the window
        assert store.persist([fake_version(incident_id(9), 1)]) == 1
        left = {r[0] for r in store._conn.execute("SELECT incident_id FROM incident_version")}
        assert left == {incident_id(2), incident_id(3), incident_id(9)}        # the oldest delivered row went first


def test_rejected_rows_beyond_the_kept_number_are_pruned_oldest_first_and_counted_as_loss(db, clock):
    with open_store(db, clock, limits=StoreLimits(max_rows=4, keep_delivered_s=3600, keep_rejected_rows=2)) as store:
        fill(store, 4)
        for row in store.due(clock() + 10**9, 100):
            store.record_permanent_rejection(row, code="http_400:abc", status=400)
            clock.advance(1)
        assert store.persist([fake_version(incident_id(9), 1)]) == 1
        left = {r[0] for r in store._conn.execute("SELECT incident_id FROM incident_version")}
        assert left == {incident_id(2), incident_id(3), incident_id(4), incident_id(9)}   # only as many as needed, oldest first
        assert store.stats().rejected_pruned == 1


def test_space_freed_by_pruning_lets_the_same_version_persist_and_be_acked_with_the_real_builder(db, clock, shipped):  # noqa: F811
    with open_store(db, clock, limits=StoreLimits(max_rows=1, keep_delivered_s=0)) as store:
        pipe = real_pipe(shipped, store)
        publisher = Publisher(pipe.builder, store)
        assert publisher.publish().acked == 1                                  # v1 open
        advance_to_closed(pipe)
        refused = publisher.publish()                                          # the store holds one pending row: full
        assert (refused.refused, refused.acked, pipe.builder.stats().versions_acked) == (1, 0, 1)
        deliver(store, clock)                                                  # v1 is delivered (keep_delivered_s = 0)
        clock.advance(1)
        again = publisher.publish()                                            # the SAME frozen v2 now fits
        assert (again.acked, again.refused) == (1, 0)
        assert store._conn.execute("SELECT version, state FROM incident_version").fetchall() == [(2, "pending")]


# ---- the unresolved-ACK hazard
def test_a_persisted_but_unresolved_version_is_never_pruned_until_it_is_resolved(db, clock):
    """persist() has committed but the caller has not acknowledged yet. If the row were delivered and pruned now, a later
    'no-op' re-submission would be answered without a row behind it."""
    version = fake_version()
    with open_store(db, clock, limits=StoreLimits(keep_delivered_s=0)) as store:
        store.persist([version])
        deliver(store, clock)
        clock.advance(1)
        assert store.prune() == 0 and store.stats().rows == 1                  # delivered, aged, but unresolved
        store.resolve([version])
        assert store.prune() == 1 and store.stats().rows == 0


def test_making_room_for_a_batch_never_deletes_a_row_the_same_batch_resubmits(db, clock):
    """A is delivered and aged, B too. The batch [A, C] re-submits A (a no-op) and adds C in a store that holds two rows: room
    must come from B. Deleting A would let persist() return - and the caller acknowledge - a version with no row behind it."""
    a, b, c = (fake_version(incident_id(i), 1) for i in (1, 2, 3))
    with open_store(db, clock, limits=StoreLimits(max_rows=2, keep_delivered_s=0)) as store:
        store.persist([a, b])
        store.resolve([a, b])
        deliver(store, clock)
        clock.advance(1)
        assert store.persist([a, c]) == 1
        assert {r[0] for r in store._conn.execute("SELECT incident_id FROM incident_version")} == {a.incident_id, c.incident_id}


def test_an_ambiguous_commit_keeps_the_batch_protected_until_it_is_resubmitted_and_resolved(db, clock):
    version = fake_version()
    with open_store(db, clock, limits=StoreLimits(keep_delivered_s=0)) as store:
        real = store._conn

        class AfterCommit:
            def execute(self, sql, *args):
                result = real.execute(sql, *args)
                if sql == "COMMIT":
                    raise sqlite3.OperationalError("injected after a successful COMMIT")
                return result

            def __getattr__(self, attr):
                return getattr(real, attr)

        store._conn = AfterCommit()
        with pytest.raises(StoreError):
            store.persist([version])
        store._conn = real
        assert store.stats().rows == 1                                         # the COMMIT did succeed
        deliver(store, clock)
        clock.advance(1)
        assert store.prune() == 0                                              # not yet resolved: kept
        assert store.persist([version]) == 0                                   # the re-submission is a no-op ...
        store.resolve([version])                                               # ... after which the caller acks and resolves
        assert store.prune() == 1


# ================================================================== T9: retention and the evaluation export
def read_manifest(directory: Path) -> list[dict]:
    return [json.loads(line) for line in (directory / "manifest.jsonl").read_text(encoding="utf-8").splitlines()]


def test_export_writes_the_exact_bytes_and_a_manifest_atomically_and_idempotently(db, tmp_path, clock):
    out = tmp_path / "export"
    versions = [fake_version(incident_id(1), 1), fake_version(incident_id(1), 2, status="closed"), fake_version(incident_id(2), 1)]
    with open_store(db, clock) as store:
        store.persist(versions)
        report = store.export_versions(out)
        assert (report.written, report.already_present, report.corrupt, report.failed) == (3, 0, 0, 0)
        for v in versions:
            exported = out / f"{v.incident_id.replace(':', '%3A')}.v{v.version}.json"
            assert exported.read_bytes() == v.document                       # verbatim, never re-serialized
        manifest = read_manifest(out)
        assert {(m["incident_id"], m["version"], m["state"]) for m in manifest} == {(v.incident_id, v.version, "pending") for v in versions}
        assert all(m["sha256"] == hashlib.sha256(v.document).hexdigest() for m, v in zip(sorted(manifest, key=lambda m: (m["incident_id"], m["version"])), versions))
        assert store._conn.execute("SELECT COUNT(*) FROM incident_version WHERE exported_ms IS NOT NULL").fetchone()[0] == 3
        again = store.export_versions(out)
        assert (again.written, again.already_present) == (0, 3) and len(read_manifest(out)) == 3
        only = store.export_versions(tmp_path / "one", incident_ids=[incident_id(2)])
        assert only.written == 1
        none = store.export_versions(tmp_path / "none", states=["rejected"])
        assert none.written == 0
        assert len(deliver(store, clock)) == 2                               # FIFO: v1 of each incident; v2 waits behind its v1
        store.export_versions(out)                                           # state changed: one more manifest line for those two
        assert len(read_manifest(out)) == 5 and not list(out.glob("*.tmp-*"))


def test_export_never_overwrites_a_different_file_and_tolerates_a_torn_manifest(db, tmp_path):
    out = tmp_path / "export"
    out.mkdir()
    version = fake_version()
    (out / f"{version.incident_id.replace(':', '%3A')}.v1.json").write_bytes(b"something else")
    (out / "manifest.jsonl").write_bytes(b'{"incident_id": "torn')
    with open_store(db) as store:
        store.persist([version, fake_version(incident_id(2), 1)])
        report = store.export_versions(out)
        assert (report.written, report.failed) == (1, 1) and store.stats().export_failed == 1
        assert (out / f"{version.incident_id.replace(':', '%3A')}.v1.json").read_bytes() == b"something else"
    lines = (out / "manifest.jsonl").read_bytes().split(b"\n")
    assert lines[0] == b'{"incident_id": "torn' and json.loads(lines[1])["incident_id"] == incident_id(2)    # the torn line was closed


def test_with_an_export_directory_a_delivered_row_is_pruned_only_after_it_was_exported(db, tmp_path, clock):
    out = tmp_path / "export"
    with open_store(db, clock, export_dir=out, limits=StoreLimits(max_rows=2, keep_delivered_s=0)) as store:
        first, second, third = (fake_version(incident_id(i), 1) for i in (1, 2, 3))
        store.persist([first, second])
        store.resolve([first, second])
        deliver(store, clock)
        clock.advance(1)
        assert store.persist([third]) == 1
        assert (out / f"{first.incident_id.replace(':', '%3A')}.v1.json").read_bytes() == first.document
        assert [m["incident_id"] for m in read_manifest(out)] == [first.incident_id]
        assert store._conn.execute("SELECT COUNT(*) FROM incident_version WHERE incident_id=?", (first.incident_id,)).fetchone()[0] == 0


def test_an_export_failure_keeps_the_row_counts_it_and_may_end_in_store_full(db, tmp_path, clock):
    blocked = tmp_path / "not-a-directory"
    blocked.write_text("a file where the export directory should be")
    with open_store(db, clock, export_dir=blocked, limits=StoreLimits(max_rows=1, keep_delivered_s=0)) as store:
        first = fake_version(incident_id(1), 1)
        store.persist([first])
        store.resolve([first])
        deliver(store, clock)
        clock.advance(1)
        with pytest.raises(StoreFull):
            store.persist([fake_version(incident_id(2), 1)])
        assert store.stats().rows == 1 and store.stats().delivered == 1 and store.stats().export_failed >= 1


def test_a_version_exported_before_pruning_verifies_against_a_recorder_record(db, tmp_path, clock, shipped):  # noqa: F811
    """The M7 requirement: the exact historical bytes of the named version stay available. Real builder, real suppression
    records, the shared digest helper (``recorder.event_digest``)."""
    out = tmp_path / "export"
    with open_store(db, clock, export_dir=out, limits=StoreLimits(keep_delivered_s=0)) as store:
        pipe = threshold_pipe(shipped, id_factory=store.new_incident_id, limits=IncidentLimits(max_suppression_records=100))
        publisher = Publisher(pipe.builder, store)
        publisher.publish()                                                    # v1 (open)
        pipe.feed(*scan(2, 4))                                                 # suppressed repeats ...
        pipe.feed(*scan(2.5, 4))
        publisher.publish()                                                    # ... resolved when v2 is frozen: the records name v2
        records = pipe.builder.drain_suppression_records()
        assert len(records) == 8 and {r.incident_version for r in records} == {2}
        advance_to_closed(pipe)
        publisher.publish()                                                    # v3 (closed): v2 is now historical
        while deliver(store, clock):                                           # FIFO: the whole chain is delivered
            pass
        assert store.stats().delivered == 3 and store.prune() == 3             # all pruned, each exported first
        assert store.stats().rows == 0
        for record in records:
            exported = out / f"{record.incident_id.replace(':', '%3A')}.v{record.incident_version}.json"
            doc = json.loads(exported.read_bytes())
            events = {item["event_id"]: item["event"] for item in doc["evidence"]}
            assert record.bound_events
            for _step, event_id, digest in record.bound_events:
                assert rec.digest_matches(events[event_id], digest)            # M7's check, on the exported bytes alone


# ================================================================== migrations scaffold
def test_migrations_run_in_order_each_in_its_own_transaction_and_a_missing_step_refuses():
    conn = sqlite3.connect(":memory:", isolation_level=None)
    ran = []
    steps = {1: lambda c: (c.execute("CREATE TABLE a(x)"), ran.append(1)), 2: lambda c: (c.execute("CREATE TABLE b(x)"), ran.append(2))}
    store_module._apply_migrations(conn, 1, 3, steps)
    assert ran == [1, 2] and conn.execute("PRAGMA user_version").fetchone()[0] == 3
    conn = sqlite3.connect(":memory:", isolation_level=None)

    def broken(c):
        c.execute("CREATE TABLE half(x)")
        raise RuntimeError("step failed")

    with pytest.raises(RuntimeError):
        store_module._apply_migrations(conn, 1, 3, {1: lambda c: c.execute("CREATE TABLE a(x)"), 2: broken})
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 2            # step 1 stays, step 2 rolled back whole
    assert [r[0] for r in conn.execute("SELECT name FROM sqlite_master")] == ["a"]
    with pytest.raises(StoreIncompatible):
        store_module._apply_migrations(sqlite3.connect(":memory:", isolation_level=None), 1, 2, {})
    assert store_module.SCHEMA_VERSION == 1 and store_module._MIGRATIONS == {}


def test_the_store_files_are_owner_only_on_posix(db):
    if os.name == "nt":
        pytest.skip("POSIX permission bits only; on Windows the per-user data directory ACL applies")
    with open_store(db):
        assert (db.stat().st_mode & 0o077) == 0
