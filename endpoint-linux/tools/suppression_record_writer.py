"""Lab writer for Core's suppression records (interface revision 3, sections 1, 2 and 7).

For an isolated lab run that evaluates context-only runs with M7. It imports nothing from
Core: it calls `drain_suppression_records()`, `pending_suppression_records()` and `stats()`
on the builder it is given, and `to_record(producer)` on each drained occurrence.

One writer owns one new file. Drain often enough that Core's bounded buffer does not evict
records, and close it (or leave the `with` block) after the last incident version was
frozen. The summary line is written last, on an error exit too. A killed process (SIGKILL,
or SIGTERM without a handler) leaves no summary, which M7 reads as an incomplete file.
"""

import io
import json
import logging
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Self

LOG = logging.getLogger(__name__)


def open_new(path: Path) -> io.FileIO:
    """A new, unbuffered record file; an existing one is evidence and is never overwritten."""
    return io.FileIO(path, "xb")


def line_of(value: Mapping[str, Any]) -> str:
    """One line; equal content gives equal text. NaN and infinity raise."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


class SuppressionRecordWriter:
    def __init__(
        self,
        path: Path,
        builder: Any,
        producer: Mapping[str, str],
        *,
        lost_before: int = 0,
    ) -> None:
        """`lost_before` is the previous file's `lost_total` when one builder fills several
        files; `lost` is the builder's loss count since that last summary."""
        self.builder = builder
        self.producer = dict(producer)
        self.lost_before = lost_before
        self.lost_total: int | None = None  # the builder's count at close, once read
        self.written = 0
        self.write_failed = 0
        self._unreadable = False  # a Core call failed: the counts are not all known
        self._seen: dict[str, str] = {}  # occurrence_id -> the line written for it
        self._queue: list[Any] = []  # drained, not yet written or counted
        self._summary: dict[str, Any] | None = None
        self._file = open_new(path)

    def __enter__(self) -> Self:
        return self

    def __exit__(self, kind: object, error: BaseException | None, trace: object) -> None:
        try:
            self.close()
        except Exception:
            if error is None:
                raise
            LOG.exception("suppression record file could not be closed; it is incomplete")

    def drain(self) -> int:
        """Write the records Core has finalised; returns the number of lines written."""
        if self._summary is not None:
            raise RuntimeError("the suppression record file is closed")
        before = self.written
        try:
            self._queue.extend(self.builder.drain_suppression_records())
        except BaseException as exc:
            # Core removes records as it drains, so how many are gone is unknown.
            self._unreadable = True
            if not isinstance(exc, Exception):
                raise
            LOG.exception("drain_suppression_records failed")
        while self._queue:
            try:
                self._write(self._queue[0])
            except Exception:
                LOG.exception("a suppression record was not written")
                self.write_failed += 1
            self._queue.pop(0)
        return self.written - before

    def close(self) -> dict[str, Any]:
        """Drain once more and write the summary line; returns it."""
        if self._summary is not None:
            return self._summary
        try:
            self.drain()
        finally:
            self.write_failed += len(self._queue)  # drained, but never written
            self._queue.clear()
            summary = self._summarise()
            try:
                self._append(line_of(summary))
                os.fsync(self._file.fileno())
                self._summary = summary
            finally:
                self._file.close()
        return summary

    def _write(self, occurrence: Any) -> None:
        record = occurrence.to_record(self.producer)
        identity, line = record["occurrence_id"], line_of(record)
        if identity in self._seen:
            if self._seen[identity] == line:
                return  # an exact duplicate collapses: no line, no failure
            raise ValueError(f"occurrence {identity} again with different content")
        self._append(line)
        self._seen[identity] = line
        self.written += 1

    def _append(self, line: str) -> None:
        """Append the whole line or nothing."""
        data = memoryview((line + "\n").encode("utf-8"))
        start = self._file.tell()
        try:
            while data:
                data = data[self._file.write(data) :]
        except BaseException:
            try:
                self._file.seek(start)
                self._file.truncate()
            except OSError:
                LOG.exception("a partial line stays in the file; M7 will reject it")
            raise

    def _summarise(self) -> dict[str, Any]:
        lost = pending = None
        try:
            total = self.builder.stats().suppression_records_lost
            waiting = self.builder.pending_suppression_records()
            if type(total) is not int or type(waiting) is not int:
                raise TypeError("Core counts are not integers")
            if total < self.lost_before or waiting < 0:
                raise ValueError("Core counts contradict lost_before")
            self.lost_total, lost, pending = total, total - self.lost_before, waiting
        except Exception:
            LOG.exception("the builder's counts could not be read")
            self._unreadable = True
        known = self.write_failed + (lost or 0) + (pending or 0)
        summary: dict[str, Any] = {"kind": "summary", "records": self.written}
        if self._unreadable:
            # No breakdown is invented: at least this many failures, never zero.
            return summary | {"recording_failures": max(1, known)}
        return summary | {
            "recording_failures": known,
            "lost": lost,
            "pending": pending,
            "write_failed": self.write_failed,
        }
