"""SYNTHETIC: the lab suppression-record writer with stub Core objects.

The stubs have only the four methods the writer may call. Every file the writer produces is
read back with M7's own reader.
"""

import ast
import io
import json
import os
import signal
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from nexus_eval.records import load_records
from tests.test_eval_m7_context import identify, occ
from tools.suppression_record_writer import SuppressionRecordWriter

from tools import suppression_record_writer as writer_module

PRODUCER = {"package": "synthetic-test", "version": "0", "git_sha": "unknown"}


def fields(n, **changes):
    """A synthetic format 1.0 record for detection `n`."""
    event = f"linux-vm-01:evt-{n:012x}"
    value = {
        "record_format_version": "1.0",
        "occurrence_id": None,
        "endpoint_id": "linux-vm-01",
        "os": "linux",
        "rule_id": "NX-LIN-002",
        "rule_version": "1.0",
        "root_process_instance_id": "linux-vm-01:root",
        "counting_process_instance_id": None,
        "trigger_event_id": event,
        "matched_at_utc": "2026-11-15T10:00:03.000Z",
        "bindings": {"net": event},
        "bound_events": {"net": {"event_id": event, "event_sha256": occ(event)}},
        "disposition": "merged",
        "reason": None,
        "incident_id": "linux-vm-01:INC-1",
        "incident_version": 1,
        "evidence": "complete",
        "already_represented": False,
    }
    value |= changes
    return identify(value)


class Occurrence:
    def __init__(self, n=1, error=None, **changes):
        self.value, self.error = fields(n, **changes), error

    def to_record(self, producer):
        if self.error:
            raise self.error
        return self.value | {"producer": dict(producer)}


class Builder:
    def __init__(self, *batches, lost=0, pending=0):
        self.batches, self.lost, self.pending = list(batches), lost, pending

    def drain_suppression_records(self):
        batch = self.batches.pop(0) if self.batches else ()
        if isinstance(batch, BaseException):
            raise batch
        return tuple(batch)

    def pending_suppression_records(self):
        return self.pending

    def stats(self):
        return SimpleNamespace(suppression_records_lost=self.lost)


def lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def summary(records, lost=0, pending=0, write_failed=0):
    return {
        "kind": "summary",
        "records": records,
        "recording_failures": lost + pending + write_failed,
        "lost": lost,
        "pending": pending,
        "write_failed": write_failed,
    }


def test_records_then_one_summary_last_and_m7_reads_it_complete(tmp_path):
    path = tmp_path / "records.jsonl"
    with SuppressionRecordWriter(path, Builder([Occurrence(1)], [Occurrence(2)]), PRODUCER) as out:
        assert out.drain() == 1
        assert [line.get("kind") for line in lines(path)] == [None]  # written as drained
    *records, last = lines(path)
    assert [r["producer"] for r in records] == [PRODUCER, PRODUCER]
    assert last == summary(2)  # close() drains the second batch before the summary
    loaded = load_records(path)
    assert loaded.complete and len(loaded.entries) == 2


def test_exact_duplicates_collapse_without_a_failure(tmp_path):
    path = tmp_path / "records.jsonl"
    builder = Builder([Occurrence(1), Occurrence(1)], [Occurrence(1)])
    with SuppressionRecordWriter(path, builder, PRODUCER) as out:
        out.drain()
    assert len(lines(path)) == 2 and lines(path)[-1] == summary(1)
    assert load_records(path).complete


def test_same_id_with_different_content_keeps_the_first(tmp_path):
    path = tmp_path / "records.jsonl"
    first, second = Occurrence(1), Occurrence(1, disposition="duplicate")
    assert first.value["occurrence_id"] == second.value["occurrence_id"]
    with SuppressionRecordWriter(path, Builder([first, second]), PRODUCER):
        pass
    record, last = lines(path)
    assert record["disposition"] == "merged"
    assert last == summary(1, write_failed=1)
    assert not load_records(path).complete  # loads: no exit 2, but incomplete


@pytest.mark.parametrize(
    "bad",
    [
        Occurrence(2, error=ValueError("no digest")),
        Occurrence(2, reason=float("nan")),
        Occurrence(2, reason="\ud800"),
        Occurrence(2, reason=object()),
    ],
    ids=["to_record_raises", "not_a_number", "lone_surrogate", "not_json"],
)
def test_a_record_that_cannot_be_written_is_counted(tmp_path, bad):
    path = tmp_path / "records.jsonl"
    with SuppressionRecordWriter(path, Builder([Occurrence(1), bad, Occurrence(3)]), PRODUCER):
        pass
    assert len(lines(path)) == 3 and lines(path)[-1] == summary(2, write_failed=1)
    assert len(load_records(path).entries) == 2


class TornFile(io.FileIO):
    """Writes half of the line for detection 2, then fails."""

    error: BaseException = OSError("disk full")

    def write(self, data):
        if b"evt-000000000002" in bytes(data):
            super().write(bytes(data)[:40])
            raise self.error
        return super().write(data)


def torn(monkeypatch, error):
    monkeypatch.setattr(TornFile, "error", error)
    monkeypatch.setattr(writer_module, "open_new", lambda path: TornFile(path, "xb"))


def test_a_half_written_line_is_removed_and_counted(tmp_path, monkeypatch):
    torn(monkeypatch, OSError("disk full"))
    path = tmp_path / "records.jsonl"
    with SuppressionRecordWriter(
        path, Builder([Occurrence(1), Occurrence(2), Occurrence(3)]), PRODUCER
    ):
        pass
    assert len(lines(path)) == 3 and lines(path)[-1] == summary(2, write_failed=1)
    load_records(path)


def test_interrupt_during_a_write_still_ends_with_the_summary(tmp_path, monkeypatch):
    torn(monkeypatch, KeyboardInterrupt())
    path = tmp_path / "records.jsonl"
    builder = Builder([Occurrence(1), Occurrence(2), Occurrence(3)])
    with pytest.raises(KeyboardInterrupt), SuppressionRecordWriter(path, builder, PRODUCER) as out:
        out.drain()
    last = lines(path)[-1]
    assert last["kind"] == "summary" and last["records"] == len(lines(path)) - 1
    # Detection 2 was drained and is retried at close; it and any other unwritten one count.
    assert last["records"] + last["write_failed"] == 3 and last["write_failed"] >= 1
    assert not load_records(path).complete


def test_lost_is_the_delta_and_pending_the_count_at_close(tmp_path):
    first, second = tmp_path / "a.jsonl", tmp_path / "b.jsonl"
    builder = Builder([Occurrence(1)], [Occurrence(2)], lost=3, pending=2)
    with SuppressionRecordWriter(first, builder, PRODUCER) as out:
        pass
    assert lines(first)[-1] == summary(1, lost=3, pending=2)  # nothing summarised before: all 3
    assert out.lost_total == 3
    builder.lost, builder.pending = 5, 0
    with SuppressionRecordWriter(second, builder, PRODUCER, lost_before=out.lost_total):
        pass
    assert lines(second)[-1] == summary(1, lost=2)
    assert not load_records(second).complete


def test_summary_is_written_on_an_error_exit_and_the_error_is_kept(tmp_path):
    path = tmp_path / "records.jsonl"
    builder = Builder([Occurrence(1)])
    with (
        pytest.raises(RuntimeError, match="lab step failed"),
        SuppressionRecordWriter(path, builder, PRODUCER),
    ):
        raise RuntimeError("lab step failed")
    assert lines(path)[-1] == summary(1)


@pytest.mark.parametrize(
    "broken", ["drain_suppression_records", "stats", "pending_suppression_records"]
)
def test_an_unreadable_builder_gives_an_incomplete_file_without_a_breakdown(tmp_path, broken):
    """The counts are unknown, so none are invented: at least one failure, no breakdown."""
    path = tmp_path / "records.jsonl"
    builder = Builder([Occurrence(1)])

    def fail():
        raise RuntimeError("builder broken")

    with SuppressionRecordWriter(path, builder, PRODUCER) as out:
        out.drain()
        setattr(builder, broken, fail)
    assert lines(path)[-1] == {"kind": "summary", "records": 1, "recording_failures": 1}
    assert not load_records(path).complete
    if broken != "drain_suppression_records":
        assert out.lost_total is None


def test_a_lost_before_above_the_builder_count_is_not_reported_as_zero(tmp_path):
    path = tmp_path / "records.jsonl"
    with SuppressionRecordWriter(path, Builder(lost=1), PRODUCER, lost_before=4):
        pass
    assert lines(path) == [{"kind": "summary", "records": 0, "recording_failures": 1}]


def test_close_is_idempotent_and_ends_the_file(tmp_path):
    path = tmp_path / "records.jsonl"
    out = SuppressionRecordWriter(path, Builder([Occurrence(1)], [Occurrence(2)]), PRODUCER)
    assert out.close() == out.close() == summary(1)
    with pytest.raises(RuntimeError, match="closed"):
        out.drain()
    assert len(lines(path)) == 2


def test_an_existing_record_file_is_never_overwritten(tmp_path):
    path = tmp_path / "records.jsonl"
    path.write_text("earlier run\n")
    with pytest.raises(FileExistsError):
        SuppressionRecordWriter(path, Builder(), PRODUCER)
    assert path.read_text() == "earlier run\n"


def test_a_failing_summary_does_not_hide_the_original_error(tmp_path, monkeypatch):
    path = tmp_path / "records.jsonl"

    class NoSpace(io.FileIO):
        def write(self, data):
            raise OSError("disk full")

    monkeypatch.setattr(writer_module, "open_new", lambda p: NoSpace(p, "xb"))
    with (
        pytest.raises(RuntimeError, match="lab step failed"),
        SuppressionRecordWriter(path, Builder(), PRODUCER),
    ):
        raise RuntimeError("lab step failed")
    with pytest.raises(OSError, match="disk full"):
        SuppressionRecordWriter(tmp_path / "b.jsonl", Builder(), PRODUCER).close()


def test_the_writer_imports_nothing_from_core():
    tree = ast.parse(Path(writer_module.__file__).read_text(encoding="utf-8"))
    imported = {
        name
        for node in ast.walk(tree)
        if isinstance(node, (ast.Import, ast.ImportFrom))
        for name in (
            [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module]
        )
    }
    assert not [name for name in imported if name.startswith("nexus")]


def test_interrupt_inside_the_drain_never_leaves_a_complete_looking_file(tmp_path):
    """Core removes records as it drains: interrupted there, their number is unknown."""
    path = tmp_path / "records.jsonl"
    builder = Builder([Occurrence(1)], KeyboardInterrupt())
    with pytest.raises(KeyboardInterrupt), SuppressionRecordWriter(path, builder, PRODUCER) as out:
        out.drain()
        out.drain()
    assert lines(path)[-1] == {"kind": "summary", "records": 1, "recording_failures": 1}


KILLED_RUN = """
import os, signal, sys
from tests.test_suppression_record_writer import PRODUCER, Builder, Occurrence
from tools.suppression_record_writer import SuppressionRecordWriter

writer = SuppressionRecordWriter(sys.argv[1], Builder([Occurrence(1), Occurrence(2)]), PRODUCER)
writer.drain()
os.kill(os.getpid(), signal.SIGKILL)
"""


def test_a_killed_run_leaves_an_incomplete_file_that_m7_reads(tmp_path):
    path = tmp_path / "records.jsonl"
    env = os.environ | {"PYTHONPATH": os.pathsep.join(sys.path)}
    run = subprocess.run([sys.executable, "-c", KILLED_RUN, str(path)], env=env, check=False)
    assert run.returncode == -signal.SIGKILL
    assert [line.get("kind") for line in lines(path)] == [None, None]  # no summary
    loaded = load_records(path)
    assert not loaded.complete and len(loaded.entries) == 2
