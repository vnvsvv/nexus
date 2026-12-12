"""A5-1 durable incident store: one SQLite file that holds every frozen incident version until it is delivered.

The durable boundary (docs: ``plans/A5``, section 5): ``builder.flush() -> store.persist(batch) -> COMMIT -> builder.ack()``.
The store never acknowledges anything itself: ``Publisher`` (publisher.py) is the only caller of ``IncidentBuilder.ack``.

Rules that hold for every method here
    * A frozen version is an immutable row ``(incident_id, version)`` with its exact bytes and their sha256. The bytes are
      stored, sent and exported verbatim and never re-serialized. A trigger refuses ``UPDATE`` of the immutable columns.
    * Limits are LOGICAL (row counts and the sum of document lengths). Physical file sizes (database, ``-wal``, free pages)
      are only measured, never bounded.
    * ``pending``, ``quarantined`` and ``corrupt`` rows are never pruned, and neither is a row whose ``persist`` has not
      yet been resolved by ``resolve()`` (the ack is not yet known to have happened).
    * Error codes, log fields and ``last_code`` come from a fixed vocabulary. No exception text from the network, no
      response body, no token and no incident content is ever stored or logged.
    * Only confirmed corruption moves a store aside. Every other failure to open refuses, and nothing replaces the file.
"""
from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import quote

from .incident import PendingVersion

log = logging.getLogger(__name__)

APPLICATION_ID: Final = 0x4E585331          # "NXS1"
SCHEMA_VERSION: Final = 1
SIDECARS: Final = ("-wal", "-shm", "-journal")
POISON_STREAK: Final = 30                   # consecutive 5xx answers for one row ...
POISON_WITNESSES: Final = 3                 # ... and this many other rows delivered since the streak began
SERVER_STATUSES: Final = ("stored", "duplicate", "stale")
_ENDPOINT = re.compile(r"^[a-z0-9-]+$")      # the id pattern of incident.schema.json needs this for the id prefix
_KEEP_STATES: Final = ("pending", "delivered", "rejected", "quarantined", "corrupt")

RETRY: Final = "retry"
QUARANTINED: Final = "quarantined"
IGNORED: Final = "ignored"                   # the row is no longer pending (requeued, rejected, pruned): nothing recorded


# ================================================================== errors
class StoreError(Exception):
    """Base class. ``code`` is a fixed word; the message never carries content, paths or driver text."""

    def __init__(self, code: str) -> None:
        super().__init__(f"{type(self).__name__}: {code}")
        self.code = code


class StoreLocked(StoreError):
    """Another process (or another open in this one) owns the store."""


class StoreCorrupt(StoreError):
    """SQLite reported corruption (``on_corrupt='refuse'``, a second failure after quarantine, or corruption found at run time)."""


class StoreIncompatible(StoreError):
    """Not this endpoint's NEXUS store: foreign file, other endpoint, newer schema, or a file set that cannot be trusted."""


class StoreIOError(StoreError):
    """Permission, busy, disk full or other I/O failure: nothing was changed that the caller may rely on."""


class StoreFull(StoreError):
    """A logical limit refuses the batch. Nothing was written. ``code`` names the limit that failed."""


class ImmutableViolation(StoreError):
    """A different document for an existing (incident_id, version). Nothing was changed."""


# ================================================================== value types
@dataclass(frozen=True)
class StoreLimits:
    """Initial defaults (to be measured on realistic L1-L3 runs). All logical."""

    max_rows: int = 2000                     # every state
    max_pending_rows: int = 500
    max_logical_bytes: int = 256 * 1024 * 1024
    max_pending_bytes: int = 64 * 1024 * 1024
    max_document_bytes: int = 2 * 1024 * 1024
    keep_delivered_s: float = 24 * 3600.0
    keep_rejected_rows: int = 200

    def __post_init__(self) -> None:
        for name in ("max_rows", "max_pending_rows", "max_logical_bytes", "max_pending_bytes", "max_document_bytes"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise ValueError(f"StoreLimits.{name} must be a positive integer")
        if isinstance(self.keep_rejected_rows, bool) or not isinstance(self.keep_rejected_rows, int) or self.keep_rejected_rows < 0:
            raise ValueError("StoreLimits.keep_rejected_rows must be a non-negative integer")
        if isinstance(self.keep_delivered_s, bool) or not isinstance(self.keep_delivered_s, (int, float)) or self.keep_delivered_s < 0:
            raise ValueError("StoreLimits.keep_delivered_s must be non-negative")


@dataclass(frozen=True)
class OutboxRow:
    """One version due for delivery. ``document`` is sha256-verified."""

    incident_id: str
    version: int
    status: str
    sha256: str
    document: bytes
    attempts: int
    streak_5xx: int

    @property
    def key(self) -> tuple[str, int]:
        return (self.incident_id, self.version)


@dataclass(frozen=True)
class ExportReport:
    written: int = 0                         # files written now
    already_present: int = 0                 # identical file already there (idempotent re-run)
    corrupt: int = 0                         # sha256 mismatch: not exported, row marked corrupt
    failed: int = 0                          # I/O error or a different file already at the target: not exported


@dataclass(frozen=True)
class StoreStats:
    rows: int
    pending: int
    delivered: int
    rejected: int
    quarantined: int
    corrupt: int                             # corrupt rows retained
    pending_bytes: int
    logical_bytes: int
    physical_bytes: int                      # database + -wal + -shm: a gauge, never a bound
    acked_stale: int                         # delivered rows the server answered "stale" (protocol completion only)
    suspect_rows: int                        # pending rows with a full 5xx streak but no witnesses yet
    store_refused: int                       # persist refused for a logical limit (since open)
    rejected_pruned: int                     # rejected rows deleted to make room (data loss, since open)
    export_failed: int
    corrupt_files: int                       # unreadable stores moved aside by this open


# ================================================================== helpers
def _utc_stamp(moment: datetime | None = None) -> str:
    moment = moment or datetime.now(timezone.utc)
    return moment.strftime("%Y%m%dT%H%M%S") + f"{moment.microsecond // 1000:03d}Z"


def _iso_ms(ms: int) -> str:
    moment = datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _fsync_dir(path: Path) -> None:
    if os.name == "nt":                      # a directory cannot be opened for fsync on Windows
        return
    with contextlib.suppress(OSError):
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _write_atomic(target: Path, data: bytes) -> None:
    """Temp file in the same directory, fsync, rename over the target."""
    tmp = target.with_name(f"{target.name}.tmp-{secrets.token_hex(4)}")
    try:
        with open(tmp, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            tmp.unlink()
        raise
    _fsync_dir(target.parent)


def _rename(src: Path, dst: Path) -> None:   # one seam, so tests can simulate a crash between two renames
    os.rename(src, dst)


def _primary_code(exc: sqlite3.Error) -> int | None:
    code = getattr(exc, "sqlite_errorcode", None)
    return None if code is None else code & 0xFF


def _is_corruption(exc: sqlite3.Error) -> bool:
    """SQLITE_CORRUPT (11) or SQLITE_NOTADB (26): the only conditions that justify moving a store aside."""
    code = _primary_code(exc)
    if code is not None:
        return code in (11, 26)
    text = str(exc).lower()
    return "malformed" in text or "not a database" in text


def _wrap(exc: sqlite3.Error) -> StoreError:
    """A sqlite3 error as a StoreError with a fixed code (the driver text stays in ``__cause__`` only)."""
    code = _primary_code(exc)
    if code == 13:
        return StoreIOError("disk_full")
    if code in (5, 6):
        return StoreIOError("busy")
    if code in (3, 8, 10, 14):
        return StoreIOError("io_error")
    if _is_corruption(exc):
        return StoreCorrupt("corrupt")
    return StoreError("store_error")


class _FileLock:
    """An OS advisory lock on ``<store>.lock``, taken before SQLite is opened (msvcrt on Windows, flock elsewhere)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self._fd: int | None = None

    def acquire(self) -> None:
        try:
            fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        except OSError as exc:
            raise StoreIOError("lock_file_unavailable") from exc
        try:
            if os.name == "nt":
                import msvcrt
                os.lseek(fd, 0, 0)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            os.close(fd)
            if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK, errno.EDEADLK):
                raise StoreLocked("owned_by_another_open") from exc
            raise StoreIOError("lock_unavailable") from exc
        self._fd = fd

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is None:
            return
        with contextlib.suppress(OSError):
            if os.name == "nt":
                import msvcrt
                os.lseek(fd, 0, 0)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        with contextlib.suppress(OSError):
            os.close(fd)


# ---------------------------------------------------------------- schema
_SCHEMA = (
    "CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE incident_version(
        incident_id   TEXT NOT NULL,
        version       INTEGER NOT NULL CHECK(version >= 1),
        status        TEXT NOT NULL CHECK(status IN ('open','closed')),
        fingerprint   TEXT NOT NULL,
        sha256        TEXT NOT NULL,
        document      BLOB NOT NULL,
        persisted_ms  INTEGER NOT NULL,
        state         TEXT NOT NULL CHECK(state IN ('pending','delivered','rejected','quarantined','corrupt')),
        attempts      INTEGER NOT NULL DEFAULT 0,
        next_attempt_ms INTEGER NOT NULL DEFAULT 0,
        streak_5xx    INTEGER NOT NULL DEFAULT 0,
        streak_seq0   INTEGER,
        last_status   INTEGER, last_code TEXT,
        server_status TEXT,
        finished_ms   INTEGER,
        exported_ms   INTEGER,
        PRIMARY KEY (incident_id, version))""",
    "CREATE INDEX ix_due ON incident_version(state, next_attempt_ms)",
    """CREATE TRIGGER immutable_version BEFORE UPDATE OF incident_id, version, status, fingerprint, sha256, document, persisted_ms
        ON incident_version BEGIN SELECT RAISE(ABORT, 'frozen version is immutable'); END""",
)

# Ordered DDL steps keyed by the user_version they upgrade FROM. None in A5-1 (A6 adds its tables as version 2).
_MIGRATIONS: dict[int, Callable[[Any], None]] = {}


def _apply_migrations(conn: Any, current: int, target: int, steps: dict[int, Callable[[Any], None]]) -> None:
    """Run ``steps[v]`` for v in current..target-1, each in its own transaction that also sets ``user_version``."""
    for version in range(current, target):
        step = steps.get(version)
        if step is None:
            raise StoreIncompatible("no_migration_path")
        conn.execute("BEGIN IMMEDIATE")
        try:
            step(conn)
            conn.execute(f"PRAGMA user_version={version + 1}")
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            raise


_DUE_SQL = """
SELECT v.incident_id, v.version, v.status, v.sha256, v.document, v.attempts, v.streak_5xx FROM incident_version v
WHERE v.state='pending' AND v.next_attempt_ms <= :now
  AND NOT EXISTS (SELECT 1 FROM incident_version p WHERE p.incident_id=v.incident_id AND p.state='pending' AND p.version < v.version)
ORDER BY v.persisted_ms, v.incident_id, v.version LIMIT :n"""


# ================================================================== the store
class IncidentStore:
    """One SQLite connection behind one in-process lock; exclusive ownership of the file (lock file + EXCLUSIVE locking)."""

    # ------------------------------------------------------------------ open
    @classmethod
    def open(cls, path: str | os.PathLike[str], limits: StoreLimits | None = None, *, endpoint_id: str,
             on_corrupt: Literal["quarantine", "refuse"] = "quarantine", export_dir: str | os.PathLike[str] | None = None,
             requeue_quarantined: bool = False, clock_ms: Callable[[], int] | None = None) -> IncidentStore:
        """Open (or create) the store at ``path``. Raises a ``StoreError`` subclass instead of ever starting without one.

        ``on_corrupt='quarantine'`` moves a CONFIRMED-corrupt file set aside (crash-safe, see ``_quarantine``) and starts a
        fresh store; ``'refuse'`` raises ``StoreCorrupt`` and leaves everything as it is. ``requeue_quarantined`` returns
        quarantined rows to pending at start (the ``NEXUS_REQUEUE_QUARANTINED_ON_START`` behaviour)."""
        if not isinstance(endpoint_id, str) or not _ENDPOINT.fullmatch(endpoint_id):
            raise ValueError("endpoint_id must match ^[a-z0-9-]+$ (it prefixes every incident id)")
        if on_corrupt not in ("quarantine", "refuse"):
            raise ValueError("on_corrupt must be 'quarantine' or 'refuse'")
        limits = limits if limits is not None else StoreLimits()
        if not isinstance(limits, StoreLimits):
            raise TypeError("limits must be a StoreLimits")
        path = Path(path)
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        except OSError as exc:
            raise StoreIOError("directory_unavailable") from exc
        lock = _FileLock(path.with_name(path.name + ".lock"))
        lock.acquire()
        try:
            conn, corrupt_files = cls._open_locked(path, endpoint_id, on_corrupt)
        except BaseException:
            lock.release()
            raise
        store = cls(path, conn, lock, limits, endpoint_id, Path(export_dir) if export_dir is not None else None,
                    clock_ms or (lambda: int(time.time() * 1000)))
        store._counters["corrupt_files"] = corrupt_files
        if requeue_quarantined:
            store.requeue()
        return store

    def __init__(self, path: Path, conn: sqlite3.Connection, lock: _FileLock, limits: StoreLimits, endpoint_id: str,
                 export_dir: Path | None, clock_ms: Callable[[], int]) -> None:
        self.path = path
        self.limits = limits
        self.endpoint_id = endpoint_id
        self.export_dir = export_dir
        self._conn = conn
        self._file_lock = lock
        self._clock_ms = clock_ms
        self._lock = threading.RLock()
        self._closed = False
        self._unresolved: set[tuple[str, int]] = set()
        self._counters = {"store_refused": 0, "rejected_pruned": 0, "export_failed": 0, "corrupt_files": 0,
                          "immutable_violations": 0}

    @classmethod
    def _open_locked(cls, path: Path, endpoint_id: str, on_corrupt: str) -> tuple[sqlite3.Connection, int]:
        cls._finish_pending_quarantine(path)
        corrupt_files = 0
        for attempt in (0, 1):
            preopen = cls._inspect_and_preopen(path)
            try:
                conn = cls._connect_and_check(path, endpoint_id)       # closes its connection itself on any failure
            except sqlite3.DatabaseError as exc:
                if not _is_corruption(exc):
                    raise _wrap(exc) from exc
                if on_corrupt == "refuse" or attempt == 1:
                    raise StoreCorrupt("corrupt") from exc
                log.error("incident store is corrupt: moving the file set aside")
                cls._quarantine(path)
                corrupt_files += 1
                continue
            if preopen is not None:
                shutil.rmtree(preopen, ignore_errors=True)
            return conn, corrupt_files
        raise StoreCorrupt("corrupt")        # pragma: no cover - the loop returns or raises

    # ---- the file set before SQLite touches it
    @staticmethod
    def _size(path: Path) -> int:
        try:
            return path.stat().st_size
        except FileNotFoundError:
            return 0
        except OSError as exc:
            raise StoreIOError("io_error") from exc

    @classmethod
    def _inspect_and_preopen(cls, path: Path) -> Path | None:
        """Refuse a sidecar without its database (opening would replay it into a new file); copy the triple before a
        non-empty WAL can be replayed. Returns the preopen directory, removed only after a successful open."""
        main = cls._size(path)
        wal = cls._size(Path(f"{path}-wal"))
        if main == 0:
            if wal or cls._size(Path(f"{path}-journal")):
                raise StoreIncompatible("orphan_sidecar")
            if not path.exists():
                try:
                    os.close(os.open(path, os.O_CREAT | os.O_WRONLY, 0o600))   # owner-only from the start (POSIX)
                except OSError as exc:
                    raise StoreIOError("create_failed") from exc
            return None
        if not wal:
            return None
        directory = Path(f"{path}.preopen-{_utc_stamp()}")
        try:
            directory.mkdir(mode=0o700)
            for suffix in ("", "-wal", "-shm"):
                source = Path(f"{path}{suffix}")
                if source.exists():
                    shutil.copy2(source, directory / source.name)
        except OSError as exc:
            raise StoreIOError("preopen_copy_failed") from exc
        return directory

    @classmethod
    def _connect_and_check(cls, path: Path, endpoint_id: str) -> sqlite3.Connection:
        try:
            conn = sqlite3.connect(str(path), isolation_level=None, check_same_thread=False, timeout=5.0)
        except sqlite3.Error as exc:
            raise _wrap(exc) from exc
        try:
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA locking_mode=EXCLUSIVE")
            app_id = conn.execute("PRAGMA application_id").fetchone()[0]    # reads only: a foreign file stays byte-identical
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            objects = conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0]
            new = app_id == 0 and version == 0 and objects == 0
            if not new:
                if app_id != APPLICATION_ID:
                    raise StoreIncompatible("foreign_database")
                if version > SCHEMA_VERSION:
                    raise StoreIncompatible("newer_schema")
                if version < 1:
                    raise StoreIncompatible("unknown_schema")
            else:
                conn.execute("PRAGMA auto_vacuum=INCREMENTAL")              # only effective before the first table
            mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(mode).lower() != "wal":
                raise StoreIOError("wal_unavailable")
            conn.execute("PRAGMA synchronous=FULL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(f"PRAGMA journal_size_limit={64 * 1024 * 1024}")
            if new:
                cls._create(conn, endpoint_id)
            else:
                _apply_migrations(conn, version, SCHEMA_VERSION, _MIGRATIONS)
                meta = dict(conn.execute("SELECT key, value FROM meta").fetchall())
                if meta.get("endpoint_id") is None:
                    raise StoreIncompatible("bad_meta")
                if meta["endpoint_id"] != endpoint_id:
                    raise StoreIncompatible("endpoint_mismatch")
            result = [row[0] for row in conn.execute("PRAGMA quick_check").fetchall()]
            if result != ["ok"]:
                raise _QuickCheckFailed("quick_check found damage")
            return conn
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                conn.close()
            raise

    @staticmethod
    def _create(conn: sqlite3.Connection, endpoint_id: str) -> None:
        conn.execute("BEGIN IMMEDIATE")
        try:
            for statement in _SCHEMA:
                conn.execute(statement)
            conn.executemany("INSERT INTO meta(key, value) VALUES (?, ?)", [
                ("store_id", uuid.uuid4().hex), ("created_utc", _utc_stamp()), ("endpoint_id", endpoint_id),
                ("schema", str(SCHEMA_VERSION)), ("success_seq", "0")])
            conn.execute(f"PRAGMA application_id={APPLICATION_ID}")
            conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
            conn.execute("COMMIT")
        except BaseException:
            if conn.in_transaction:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
            raise

    # ---- crash-safe quarantine of a corrupt file set
    @staticmethod
    def _marker(path: Path) -> Path:
        return path.with_name(path.name + ".quarantine")

    @classmethod
    def _quarantine(cls, path: Path) -> None:
        """Move the main file and every sidecar to ``<name>.corrupt-<utc>[-wal|-shm|-journal]`` as one set.

        A marker file naming the target is written (atomically) FIRST. Every open completes a pending marker before it
        looks at anything else, so a crash between two renames can never leave a fresh database next to the old
        ``-wal`` (SQLite would replay that WAL into it). Sidecars move first and the main file last, so that even
        without the marker the worst intermediate state is 'database without its WAL' (detected again, never replayed
        into a new file). Any failure leaves the marker and raises: nothing replaces the store."""
        stamp = _utc_stamp()
        suffix = ""
        while any(Path(f"{path}.corrupt-{stamp}{suffix}{s}").exists() for s in ("", *SIDECARS)):
            suffix = f"-{secrets.token_hex(2)}"
        try:
            _write_atomic(cls._marker(path), json.dumps({"set": f"{stamp}{suffix}"}).encode("ascii"))
        except OSError as exc:
            raise StoreIOError("quarantine_failed") from exc
        cls._complete_quarantine(path, f"{stamp}{suffix}")

    @classmethod
    def _complete_quarantine(cls, path: Path, name: str) -> None:
        for suffix in (*SIDECARS, ""):
            source = Path(f"{path}{suffix}")
            if not source.exists():
                continue
            target = Path(f"{path}.corrupt-{name}{suffix}")
            if target.exists():
                raise StoreIncompatible("quarantine_target_exists")
            try:
                _rename(source, target)
            except OSError as exc:
                raise StoreIOError("quarantine_failed") from exc
        _fsync_dir(path.parent)
        try:
            cls._marker(path).unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise StoreIOError("quarantine_failed") from exc

    @classmethod
    def _finish_pending_quarantine(cls, path: Path) -> None:
        marker = cls._marker(path)
        if not marker.exists():
            return
        try:
            name = json.loads(marker.read_bytes())["set"]
            if not isinstance(name, str) or not re.fullmatch(r"[0-9TZ]+(-[0-9a-f]{4})?", name):
                raise ValueError
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise StoreIncompatible("quarantine_marker_invalid") from exc
        log.warning("incident store: completing an interrupted quarantine")
        cls._complete_quarantine(path, name)

    # ------------------------------------------------------------------ internals
    def _require_open(self) -> None:
        if self._closed:
            raise StoreError("closed")

    @contextlib.contextmanager
    def _tx(self):
        """One short IMMEDIATE transaction; sqlite errors become StoreErrors with a fixed code."""
        with self._lock:
            self._require_open()
            conn = self._conn
            try:
                conn.execute("BEGIN IMMEDIATE")
                yield conn
                conn.execute("COMMIT")
            except BaseException as exc:
                self._rollback()
                if isinstance(exc, sqlite3.Error):
                    raise _wrap(exc) from exc
                raise

    def _rollback(self) -> None:
        with contextlib.suppress(Exception):
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")

    def _totals(self) -> dict[str, tuple[int, int]]:
        rows = self._conn.execute(
            "SELECT state, COUNT(*), COALESCE(SUM(length(document)), 0) FROM incident_version GROUP BY state").fetchall()
        return {state: (count, size) for state, count, size in rows}

    def _success_seq(self, conn: Any) -> int:
        return int(conn.execute("SELECT value FROM meta WHERE key='success_seq'").fetchone()[0])

    # ------------------------------------------------------------------ persist
    def persist(self, pending: Iterable[PendingVersion]) -> int:
        """ONE transaction: insert every version as a ``pending`` row with its exact bytes and sha256. Returns the number
        of rows newly inserted (an identical re-submission is a no-op) only after COMMIT.

        Raises ``ImmutableViolation`` (different bytes for an existing key), ``StoreFull`` (a logical limit, after the
        allowed pruning) or ``StoreError`` (I/O, busy, invalid input). On every exception NOTHING of the batch is
        guaranteed durable: an exception after the COMMIT statement was issued is ambiguous, and the caller (Publisher)
        resubmits the same frozen version, which then is a no-op. Until ``resolve()`` the batch's keys are never pruned."""
        items = self._prepare(pending)
        if not items:
            return 0
        keys = {(p.incident_id, p.version) for p, _ in items}
        with self._lock:
            self._require_open()
            protected = keys | self._unresolved
            pruned = False
            while True:
                conn = self._conn
                issued_commit = False
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    new = self._classify(conn, items)
                    refusal = self._refusal(new)
                    if refusal is None:
                        now = self._clock_ms()
                        for p, sha in new:
                            conn.execute(
                                "INSERT INTO incident_version(incident_id, version, status, fingerprint, sha256, document, "
                                "persisted_ms, state) VALUES (?,?,?,?,?,?,?, 'pending')",
                                (p.incident_id, p.version, p.status, p.fingerprint, sha, p.document, now))
                        issued_commit = True
                        conn.execute("COMMIT")
                        self._unresolved |= keys
                        return len(new)
                    self._rollback()
                except ImmutableViolation:
                    self._rollback()
                    self._counters["immutable_violations"] += 1
                    raise
                except BaseException as exc:
                    self._rollback()
                    if issued_commit:
                        self._unresolved |= keys                       # the COMMIT may have succeeded: keep these rows
                    if isinstance(exc, sqlite3.Error):
                        raise _wrap(exc) from exc
                    raise
                reason, need_rows, need_bytes = refusal
                if pruned or reason in ("pending_rows", "pending_bytes") or not self._prune(need_rows, need_bytes, protected):
                    self._counters["store_refused"] += 1
                    log.warning("incident store refused a batch: limit=%s", reason)
                    raise StoreFull(reason)
                pruned = True

    def resolve(self, pending: Iterable[PendingVersion]) -> None:
        """The caller has finished with these versions (acknowledged them, or learned the ack is not possible): from now on
        they follow the ordinary pruning rules. Idempotent."""
        with self._lock:
            self._unresolved.difference_update((p.incident_id, p.version) for p in pending)

    def _prepare(self, pending: Iterable[PendingVersion]) -> list[tuple[PendingVersion, str]]:
        items: list[tuple[PendingVersion, str]] = []
        seen: dict[tuple[str, int], str] = {}
        for p in pending:
            if not isinstance(p, PendingVersion):
                raise TypeError("persist() needs PendingVersion objects")
            sha = _sha(p.document)
            key = (p.incident_id, p.version)
            if key in seen:
                if seen[key] != sha:
                    self._counters["immutable_violations"] += 1
                    raise ImmutableViolation("conflicting_documents_in_batch")
                continue
            if len(p.document) > self.limits.max_document_bytes:
                self._counters["store_refused"] += 1
                log.warning("incident store refused a batch: limit=document_too_large")
                raise StoreFull("document_too_large")
            try:
                body = json.loads(p.document)
                same = (body["incident_id"] == p.incident_id and body["incident_version"] == p.version
                        and body["status"] == p.status and body["endpoint_id"] == self.endpoint_id)
            except (ValueError, KeyError, TypeError):
                same = False
            if not same:
                raise StoreError("invalid_version")
            seen[key] = sha
            items.append((p, sha))
        return items

    def _classify(self, conn: Any, items: list[tuple[PendingVersion, str]]) -> list[tuple[PendingVersion, str]]:
        """The rows that are new. An existing key must carry the same sha256, else ImmutableViolation (nothing changed)."""
        new = []
        for p, sha in items:
            row = conn.execute("SELECT sha256 FROM incident_version WHERE incident_id=? AND version=?",
                               (p.incident_id, p.version)).fetchone()
            if row is None:
                new.append((p, sha))
            elif row[0] != sha:
                raise ImmutableViolation("different_bytes_for_existing_version")
        return new

    def _refusal(self, new: list[tuple[PendingVersion, str]]) -> tuple[str, int, int] | None:
        """None when ``new`` fits; else (reason, rows to free, bytes to free)."""
        if not new:
            return None
        add_rows, add_bytes = len(new), sum(len(p.document) for p, _ in new)
        totals = self._totals()
        pending_rows, pending_bytes = totals.get("pending", (0, 0))
        total_rows = sum(n for n, _ in totals.values())
        total_bytes = sum(b for _, b in totals.values())
        lim = self.limits
        if pending_rows + add_rows > lim.max_pending_rows:
            return ("pending_rows", 0, 0)
        if pending_bytes + add_bytes > lim.max_pending_bytes:
            return ("pending_bytes", 0, 0)
        need_rows = max(0, total_rows + add_rows - lim.max_rows)
        need_bytes = max(0, total_bytes + add_bytes - lim.max_logical_bytes)
        if need_rows or need_bytes:
            return ("rows" if need_rows else "bytes", need_rows, need_bytes)
        return None

    # ------------------------------------------------------------------ pruning
    def prune(self) -> int:
        """Delete every row the retention rules allow (the timer path). Returns the number of rows removed."""
        with self._lock:
            self._require_open()
            return self._prune(None, None, self._unresolved)

    def _prune_candidates(self, now_ms: int, protected: set[tuple[str, int]]) -> list[tuple[str, int, str, int]]:
        """(incident_id, version, state, length) in pruning order: delivered rows past ``keep_delivered_s``, oldest first,
        then rejected rows beyond the newest ``keep_rejected_rows``, oldest first. Never pending/quarantined/corrupt."""
        cutoff = now_ms - int(self.limits.keep_delivered_s * 1000)
        conn = self._conn
        delivered = conn.execute(
            "SELECT incident_id, version, state, length(document) FROM incident_version "
            "WHERE state='delivered' AND finished_ms <= ? ORDER BY finished_ms, persisted_ms, incident_id, version",
            (cutoff,)).fetchall()
        rejected = conn.execute(
            "SELECT incident_id, version, state, length(document) FROM incident_version WHERE state='rejected' "
            "ORDER BY COALESCE(finished_ms, persisted_ms), persisted_ms, incident_id, version").fetchall()
        excess = rejected[:max(0, len(rejected) - self.limits.keep_rejected_rows)]
        return [row for row in (*delivered, *excess) if (row[0], row[1]) not in protected]

    def _prune(self, need_rows: int | None, need_bytes: int | None, protected: set[tuple[str, int]]) -> int:
        """Remove rows to free ``need_rows`` rows and ``need_bytes`` bytes (``None``: everything allowed). With an export
        directory a row is exported first and removed only after that succeeded. All or nothing: when the need cannot be
        met nothing is deleted and 0 is returned."""
        try:
            candidates = self._prune_candidates(self._clock_ms(), protected)
            chosen: list[tuple[str, int, str, int]] = []
            freed_rows = freed_bytes = 0
            exporter = _Exporter(self.export_dir) if self.export_dir is not None else None
            for row in candidates:
                if need_rows is not None and freed_rows >= need_rows and freed_bytes >= (need_bytes or 0):
                    break
                if exporter is not None and self._export_key(exporter, row[0], row[1]) not in ("written", "present"):
                    continue
                chosen.append(row)
                freed_rows += 1
                freed_bytes += row[3]
            if not chosen or (need_rows is not None and (freed_rows < need_rows or freed_bytes < (need_bytes or 0))):
                return 0
            with self._tx() as conn:
                conn.executemany("DELETE FROM incident_version WHERE incident_id=? AND version=? AND state IN ('delivered','rejected')",
                                 [(r[0], r[1]) for r in chosen])
            lost = sum(1 for r in chosen if r[2] == "rejected")
            if lost:
                self._counters["rejected_pruned"] += lost
                log.warning("incident store pruned %d rejected row(s)%s", lost, "" if exporter is None else " after export")
            with contextlib.suppress(sqlite3.Error):
                self._conn.execute("PRAGMA incremental_vacuum")
            return len(chosen)
        except sqlite3.Error as exc:
            raise _wrap(exc) from exc

    # ------------------------------------------------------------------ delivery side
    def due(self, now_ms: int, limit: int) -> list[OutboxRow]:
        """The FIFO head of every incident that has a pending version due now: the lowest pending version only, and only
        when its ``next_attempt_ms`` has come. Each row's bytes are sha256-verified; a mismatch marks the row ``corrupt``
        (never sent, never repaired) and it is left out."""
        out: list[OutboxRow] = []
        with self._lock:
            self._require_open()
            try:
                found = self._conn.execute(_DUE_SQL, {"now": now_ms, "n": limit}).fetchall()
            except sqlite3.Error as exc:
                raise _wrap(exc) from exc
            for incident_id, version, status, sha, document, attempts, streak in found:
                document = bytes(document)
                if _sha(document) != sha:
                    self._mark_corrupt(incident_id, version)
                    continue
                out.append(OutboxRow(incident_id, version, status, sha, document, attempts, streak))
        return out

    def _mark_corrupt(self, incident_id: str, version: int) -> None:
        with self._tx() as conn:
            conn.execute("UPDATE incident_version SET state='corrupt', finished_ms=? WHERE incident_id=? AND version=? "
                         "AND state != 'corrupt'", (self._clock_ms(), incident_id, version))
        log.error("incident store: a stored document no longer matches its sha256; the row is marked corrupt")

    def record_delivered(self, row: OutboxRow, server_status: str) -> bool:
        """The server answered 200 naming this exact incident id and version. Returns False if the row was not pending."""
        if server_status not in SERVER_STATUSES:
            raise ValueError("server_status must be stored, duplicate or stale")
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE incident_version SET state='delivered', server_status=?, finished_ms=?, attempts=attempts+1, "
                "streak_5xx=0, streak_seq0=NULL, last_status=200, last_code=NULL WHERE incident_id=? AND version=? AND state='pending'",
                (server_status, self._clock_ms(), row.incident_id, row.version))
            if cur.rowcount != 1:
                return False
            conn.execute("UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key='success_seq'")
            return True

    def record_attempt_failure(self, row: OutboxRow, *, code: str, status: int | None, retry_at_ms: int) -> str:
        """A transient failure. ``status`` is the HTTP status when the server answered, ``None`` for timeouts and connection
        errors (these neither count toward nor reset the 5xx streak). Returns ``RETRY``, ``QUARANTINED`` (the poison-row
        criterion of section 6.3 was met) or ``IGNORED`` (the row is no longer pending)."""
        with self._tx() as conn:
            current = conn.execute("SELECT streak_5xx, streak_seq0 FROM incident_version WHERE incident_id=? AND version=? "
                                   "AND state='pending'", (row.incident_id, row.version)).fetchone()
            if current is None:
                return IGNORED
            streak, seq0 = current
            seq = self._success_seq(conn)
            if status is not None and 500 <= status <= 599:
                seq0 = seq0 if streak > 0 and seq0 is not None else seq
                streak += 1
            elif status is not None:                                    # any other answer for this row ends the streak
                streak, seq0 = 0, None
            poison = streak >= POISON_STREAK and seq0 is not None and seq - seq0 >= POISON_WITNESSES
            conn.execute(
                "UPDATE incident_version SET attempts=attempts+1, streak_5xx=?, streak_seq0=?, last_status=?, last_code=?, "
                "next_attempt_ms=?, state=?, finished_ms=? WHERE incident_id=? AND version=?",
                (streak, seq0, status, code, retry_at_ms, "quarantined" if poison else "pending",
                 self._clock_ms() if poison else None, row.incident_id, row.version))
        if poison:
            log.error("incident store: a row was quarantined after %d consecutive 5xx answers while other rows were delivered", streak)
            return QUARANTINED
        return RETRY

    def record_permanent_rejection(self, row: OutboxRow, *, code: str, status: int) -> bool:
        """The server will never accept this row (400 or another permanent 4xx). Bytes are kept; later versions are not blocked."""
        with self._tx() as conn:
            cur = conn.execute(
                "UPDATE incident_version SET state='rejected', attempts=attempts+1, streak_5xx=0, streak_seq0=NULL, "
                "last_status=?, last_code=?, finished_ms=? WHERE incident_id=? AND version=? AND state='pending'",
                (status, code, self._clock_ms(), row.incident_id, row.version))
            return cur.rowcount == 1

    def requeue(self, incident_id: str | None = None, version: int | None = None) -> int:
        """Explicit recovery: quarantined rows (all, one incident's, or one version) go back to pending with the streak
        cleared and ``attempts`` kept. Returns the number of rows returned. Nothing else is ever requeued automatically."""
        if version is not None and incident_id is None:
            raise ValueError("version needs an incident_id")
        where, args = "state='quarantined'", []
        if incident_id is not None:
            where += " AND incident_id=?"
            args.append(incident_id)
        if version is not None:
            where += " AND version=?"
            args.append(version)
        with self._tx() as conn:
            cur = conn.execute(f"UPDATE incident_version SET state='pending', streak_5xx=0, streak_seq0=NULL, next_attempt_ms=0, "
                               f"finished_ms=NULL WHERE {where}", args)
            return cur.rowcount

    # ------------------------------------------------------------------ identity
    def new_incident_id(self, detected_at: datetime) -> str:
        """The builder's ``id_factory``: ``<endpoint_id>:INC-<yyyymmddThhmmss>-<32 hex>`` (128 random bits), redrawn while the id
        exists among the retained rows. Uniqueness beyond the retained rows is probabilistic: pruned ids are not remembered."""
        for _ in range(8):
            candidate = f"{self.endpoint_id}:INC-{detected_at:%Y%m%dT%H%M%S}-{secrets.token_hex(16)}"
            with self._lock:
                self._require_open()
                try:
                    used = self._conn.execute("SELECT 1 FROM incident_version WHERE incident_id=? LIMIT 1", (candidate,)).fetchone()
                except sqlite3.Error as exc:
                    raise _wrap(exc) from exc
            if used is None:
                return candidate
        raise StoreError("id_exhausted")

    # ------------------------------------------------------------------ export (evaluation seam)
    def export_versions(self, dest_dir: str | os.PathLike[str], *, incident_ids: Iterable[str] | None = None,
                        states: Iterable[str] | None = None) -> ExportReport:
        """Write each selected version's exact bytes to ``<dest>/<urlquoted incident_id>.v<version>.json`` and append
        ``{incident_id, version, sha256, state, server_status, persisted_utc}`` to ``<dest>/manifest.jsonl`` (temp file +
        fsync + rename; idempotent; a different file already at the target is never overwritten). Sets ``exported_ms``.
        Default states: everything except ``corrupt``."""
        wanted = tuple(states) if states is not None else tuple(s for s in _KEEP_STATES if s != "corrupt")
        if any(s not in _KEEP_STATES for s in wanted):
            raise ValueError("unknown state")
        ids = None if incident_ids is None else set(incident_ids)
        exporter = _Exporter(Path(dest_dir))
        counts = {"written": 0, "present": 0, "corrupt": 0, "failed": 0}
        with self._lock:
            self._require_open()
            try:
                marks = ",".join("?" * len(wanted))
                keys = self._conn.execute(f"SELECT incident_id, version FROM incident_version WHERE state IN ({marks}) "
                                          "ORDER BY persisted_ms, incident_id, version", wanted).fetchall()
            except sqlite3.Error as exc:
                raise _wrap(exc) from exc
            for incident_id, version in keys:
                if ids is None or incident_id in ids:
                    counts[self._export_key(exporter, incident_id, version)] += 1
        return ExportReport(written=counts["written"], already_present=counts["present"], corrupt=counts["corrupt"],
                            failed=counts["failed"])

    def _export_key(self, exporter: _Exporter, incident_id: str, version: int) -> str:
        """'written' | 'present' | 'corrupt' | 'failed'. Verifies the sha256 first; never exports bytes that do not match."""
        row = self._conn.execute(
            "SELECT sha256, document, state, server_status, persisted_ms FROM incident_version WHERE incident_id=? AND version=?",
            (incident_id, version)).fetchone()
        if row is None:
            return "failed"
        sha, document, state, server_status, persisted_ms = row
        document = bytes(document)
        if _sha(document) != sha:
            if state != "corrupt":
                self._mark_corrupt(incident_id, version)
            return "corrupt"
        try:
            outcome = exporter.export(incident_id, version, sha, document, state, server_status, _iso_ms(persisted_ms))
            with self._tx() as conn:
                conn.execute("UPDATE incident_version SET exported_ms=? WHERE incident_id=? AND version=?",
                             (self._clock_ms(), incident_id, version))
            return outcome
        except (OSError, StoreError):
            self._counters["export_failed"] += 1
            log.error("incident store: export of a version failed; the row is kept")
            return "failed"

    # ------------------------------------------------------------------ stats and close
    def stats(self) -> StoreStats:
        with self._lock:
            self._require_open()
            try:
                totals = self._totals()
                stale = self._conn.execute("SELECT COUNT(*) FROM incident_version WHERE state='delivered' AND server_status='stale'").fetchone()[0]
                suspect = self._conn.execute("SELECT COUNT(*) FROM incident_version WHERE state='pending' AND streak_5xx >= ?",
                                             (POISON_STREAK,)).fetchone()[0]
            except sqlite3.Error as exc:
                raise _wrap(exc) from exc
            physical = sum(self._size(Path(f"{self.path}{s}")) for s in ("", "-wal", "-shm"))

            def count(state: str) -> int:
                return totals.get(state, (0, 0))[0]

            return StoreStats(
                rows=sum(n for n, _ in totals.values()), pending=count("pending"), delivered=count("delivered"),
                rejected=count("rejected"), quarantined=count("quarantined"), corrupt=count("corrupt"),
                pending_bytes=totals.get("pending", (0, 0))[1], logical_bytes=sum(b for _, b in totals.values()),
                physical_bytes=physical, acked_stale=stale, suspect_rows=suspect,
                store_refused=self._counters["store_refused"], rejected_pruned=self._counters["rejected_pruned"],
                export_failed=self._counters["export_failed"], corrupt_files=self._counters["corrupt_files"])

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            with contextlib.suppress(sqlite3.Error):
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            with contextlib.suppress(sqlite3.Error):
                self._conn.close()
            self._file_lock.release()

    def __enter__(self) -> IncidentStore:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


class _QuickCheckFailed(sqlite3.DatabaseError):
    """``PRAGMA quick_check`` found damage: confirmed corruption (no driver error code exists for it)."""

    sqlite_errorcode = 11


class _Exporter:
    """Writes versions into one directory: file by temp + fsync + rename, manifest by append + fsync."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self._seen: set[tuple[str, int, str, str | None]] | None = None

    def _manifest_seen(self) -> set[tuple[str, int, str, str | None]]:
        if self._seen is None:
            self._seen = set()
            with contextlib.suppress(FileNotFoundError):
                for line in (self.directory / "manifest.jsonl").read_bytes().splitlines():
                    try:
                        entry = json.loads(line)
                        self._seen.add((entry["incident_id"], entry["version"], entry["state"], entry.get("server_status")))
                    except (ValueError, KeyError, TypeError):
                        continue                                       # a torn last line from a crash: ignored
        return self._seen

    def export(self, incident_id: str, version: int, sha: str, document: bytes, state: str, server_status: str | None,
               persisted_utc: str) -> str:
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self.directory / f"{quote(incident_id, safe='')}.v{version}.json"
        if target.exists():
            if _sha(target.read_bytes()) != sha:
                raise StoreError("export_target_differs")             # never overwrite
            outcome = "present"
        else:
            _write_atomic(target, document)
            outcome = "written"
        seen = self._manifest_seen()
        key = (incident_id, version, state, server_status)
        if key not in seen:
            line = json.dumps({"incident_id": incident_id, "version": version, "sha256": sha, "state": state,
                               "server_status": server_status, "persisted_utc": persisted_utc},
                              sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
            manifest = self.directory / "manifest.jsonl"
            with open(manifest, "ab") as handle:
                if handle.tell() and manifest.read_bytes()[-1:] != b"\n":
                    handle.write(b"\n")                                # close a torn last line before appending
                handle.write(line)
                handle.flush()
                os.fsync(handle.fileno())
            seen.add(key)
        return outcome
