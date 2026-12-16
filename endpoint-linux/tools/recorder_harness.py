"""Recorder harness for M7 context-only evaluation (plan: claude-output m7/harness/plan.md,
revision 2 with the revision 3 reason codes and counter classification, and revision 4:
the git rule, setup refusals that delete nothing, and RECORD_VERSION_NOT_EXPORTED), with
Anas's decisions of 2026-12-13 (non-strict builder, no clock, one round per second of
event time plus one after the last event, BUILDER_ERROR, run kind and R in run.json).

A small lab evaluation driver, not the agent loop (A8). `run` feeds HostEvent JSON Lines,
one by one, through the real Core pieces in the documented order (graph, rule engine,
incident builder), publishes through Core's Publisher into Core's store, drains Core's
suppression records with the lab writer, then exports, combines and judges (plan
section 1). `combine` (step 14) rebuilds one incidents.json from Core's export folder and
checks every file against its manifest; `judge` (sections 4.3 and 4.4) decides whether the
evidence set is COMPLETE and, separately, whether a detection was lost.

Nothing here detects, builds incidents, acknowledges, delivers, responds or opens a socket:
Core does all of that except delivery and response, which nothing here calls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import platform
import re
import signal
import subprocess
import sys
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import asdict, fields
from datetime import UTC, datetime, timedelta
from importlib import metadata
from pathlib import Path
from typing import Any
from urllib.parse import quote

from nexus_endpoint_core import ProcessGraph, RuleEngine, load_rules, parse_utc
from nexus_endpoint_core.incident import (
    IncidentBuilder,
    IncidentBuilderError,
    IncidentLimits,
)
from nexus_endpoint_core.publisher import Publisher, PublishResult
from nexus_endpoint_core.recorder import producer_metadata
from nexus_endpoint_core.store import IncidentStore, StoreLimits
from tools.suppression_record_writer import SuppressionRecordWriter

from nexus_contracts import HostEvent

COMPLETE, INCOMPLETE = "COMPLETE", "INCOMPLETE"
# The standalone combine judges one export folder against its own manifest. It cannot see
# a version missing from both, so it never names the evidence set (review F1).
CONSISTENT, INCONSISTENT = "CONSISTENT", "INCONSISTENT"
EXIT_COMPLETE, EXIT_REFUSED, EXIT_INCOMPLETE = 0, 1, 4

_SHA256 = re.compile(r"[0-9a-f]{64}")

# The harness's own counters (all start at 0).
HARNESS_COUNTERS: tuple[str, ...] = (
    "input_lines",
    "input_lines_invalid",
    "events_apply_rejected",
    "events_processed",
    "publish_rounds",
)

# Plan revision 3, "Counter classification". Every counter of every source is in exactly
# one class; test_every_counter_is_classified_exactly_once enforces it.
LOSS, HOUSEKEEPING, ACTIVITY, EVIDENCE_SET = (
    "loss",
    "truncation_and_housekeeping",
    "activity",
    "evidence_set",
)
CLASSIFICATION: dict[str, dict[str, frozenset[str]]] = {
    LOSS: {
        "engine": frozenset(
            {
                "events_ignored_future",
                "events_ignored_not_in_graph",
                "events_rejected_foreign",
                "events_rejected_bad_identity",
                "sequence_candidates_evicted",
                "sequence_searches_truncated",
                "sequence_searches_exhausted",
                "sequence_candidates_unavailable",
                "threshold_events_late",
                "threshold_events_ahead",
                "threshold_witnesses_evicted",
                "threshold_values_evicted",
                "threshold_keys_evicted",
                "threshold_values_unusable",
                # placed by Claude, fail closed (plan revision 3)
                "events_ignored_duplicate",
                "placeholder_starts_skipped",
                "rules_disabled",
                "rules_rejected_at_load",
            }
        ),
        "builder": frozenset(
            {
                "matches_unrepresentable",
                "matches_unserializable",
                "matches_dropped_capacity",
                "repeats_unsupported",
                "build_errors",
            }
        ),
        "harness": frozenset({"input_lines_invalid", "events_apply_rejected"}),
        # Anas's decision item 4 (2026-12-13): the publisher's failures are losses too.
        "publish": frozenset(
            {"refused", "store_errors", "immutable_violations", "ack_errors"}
        ),
    },
    HOUSEKEEPING: {
        "engine": frozenset(
            {
                "seen_evicted",
                "suppression_expired",
                "suppression_evicted",
                "sequence_candidates_expired",
                "threshold_witnesses_expired",
                "threshold_values_expired",
                "threshold_keys_expired",
                "threshold_bindings_truncated",
            }
        ),
        "builder": frozenset(
            {
                "evidence_truncated",
                "nodes_truncated",
                "context_truncated",
                "context_rejected",
                "connections_omitted",
                "threshold_values_unwitnessed",
                "ids_redrawn",
                "merges_overflowed",
                "late_additions",
                "acks_duplicate",
            }
        ),
    },
    ACTIVITY: {
        "engine": frozenset(
            {
                "events_received",
                "events_evaluated",
                "events_ignored_no_rules",
                "matches_emitted",
                "matches_suppressed",
                "rules_enabled",
            }
        ),
        "builder": frozenset(
            {
                "incidents_created",
                "incidents_released",
                "versions_frozen",
                "versions_acked",
                "merges_fresh",
                "matches_duplicate",
                "repeats_merged",
                "repeats_duplicate",
                "repeats_orphaned",
                "orphans_promoted",
                "context_added",
            }
        ),
        "harness": frozenset({"input_lines", "events_processed", "publish_rounds"}),
        "publish": frozenset({"flushed", "inserted", "acked"}),
        "store": frozenset(
            {
                "rows",
                "pending",
                "delivered",
                "rejected",
                "quarantined",
                "pending_bytes",
                "logical_bytes",
                "physical_bytes",
                "acked_stale",
                "suspect_rows",
            }
        ),
        "export": frozenset({"written", "already_present"}),
    },
    EVIDENCE_SET: {
        "builder": frozenset(
            {
                "suppression_records_lost",
                "suppression_records_unrecordable",
                "acks_rejected",
            }
        ),
        "store": frozenset(
            {
                "corrupt",
                "store_refused",
                "rejected_pruned",
                "export_failed",
                # No reason code: it cannot be non-zero here. Core counts it only when
                # on_corrupt="quarantine" moves an unreadable store aside; the harness opens
                # a new store in a new, empty run folder with on_corrupt="refuse", which
                # raises StoreCorrupt instead (a setup refusal), and never counts.
                "corrupt_files",
            }
        ),
        "export": frozenset({"corrupt", "failed"}),
    },
}


def _class_of(source: str, name: str) -> str | None:
    for label, table in CLASSIFICATION.items():
        if name in table.get(source, ()):
            return label
    return None


# ----------------------------------------------------------------------------- combine


def export_file_name(incident_id: str, version: int) -> str:
    """Core's export file name (store.export_versions): `<urlquoted id>.v<version>.json`."""
    return f"{quote(incident_id, safe='')}.v{version}.json"


def _manifest_entry(raw: bytes) -> dict[str, Any] | None:
    """The fields combine relies on, or None if the line is not a well-typed entry."""
    try:
        entry = json.loads(raw)
    except ValueError:  # invalid JSON or invalid UTF-8
        return None
    if not isinstance(entry, dict):
        return None
    incident_id, version, digest = (
        entry.get(k) for k in ("incident_id", "version", "sha256")
    )
    if not isinstance(incident_id, str) or not incident_id:
        return None
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        return None
    if not isinstance(digest, str) or not _SHA256.fullmatch(digest):
        return None
    state = entry.get("state")
    return {
        "incident_id": incident_id,
        "version": version,
        "sha256": digest,
        "state": state if isinstance(state, str) else None,
    }


def _read_manifest(
    path: Path,
) -> tuple[dict[tuple[str, int], dict[str, Any]], dict[str, Any]]:
    """Latest valid line per (incident_id, version). Invalid lines are listed by number
    and reason only: their content is never copied into the report."""
    info: dict[str, Any] = {
        "present": path.is_file(),
        "lines": 0,
        "invalid_lines": [],
        "superseded_lines": 0,
        "conflicting_digests": [],
    }
    latest: dict[tuple[str, int], dict[str, Any]] = {}
    if not info["present"]:
        return latest, info
    pieces = path.read_bytes().split(b"\n")
    torn = pieces.pop()  # b"" when the file ends with a newline
    numbered = [(n, raw, True) for n, raw in enumerate(pieces, 1)]
    if torn:
        numbered.append((len(pieces) + 1, torn, False))
    info["lines"] = len(numbered)
    digests: dict[tuple[str, int], set[str]] = {}
    for number, raw, terminated in numbered:
        entry = _manifest_entry(raw) if terminated and raw.strip() else None
        if entry is None:
            why = (
                "torn" if not terminated else "blank" if not raw.strip() else "invalid"
            )
            info["invalid_lines"].append({"line": number, "why": why})
            continue
        key = (entry["incident_id"], entry["version"])
        if key in latest:
            info["superseded_lines"] += 1
        latest[key] = entry | {"manifest_line": number}
        digests.setdefault(key, set()).add(entry["sha256"])
    info["conflicting_digests"] = [
        {"incident_id": i, "version": v}
        for (i, v), d in sorted(digests.items())
        if len(d) > 1
    ]
    return latest, info


def _check_file(
    directory: Path, entry: dict[str, Any], conflicting: bool
) -> dict[str, Any]:
    incident_id, version = entry["incident_id"], entry["version"]
    name = export_file_name(incident_id, version)
    result: dict[str, Any] = {
        "incident_id": incident_id,
        "version": version,
        "file": name,
        "state": entry["state"],
        "manifest_line": entry["manifest_line"],
        "sha256_expected": entry["sha256"],
        "sha256_actual": None,
    }
    try:
        data = (directory / name).read_bytes()
    except FileNotFoundError:
        return result | {"verdict": "COMBINE_FILE_MISSING"}
    result["sha256_actual"] = hashlib.sha256(data).hexdigest()
    if conflicting or result["sha256_actual"] != entry["sha256"]:
        return result | {"verdict": "COMBINE_SHA256_MISMATCH"}
    try:
        document = json.loads(data)
    except ValueError:
        document = None
    if (
        not isinstance(document, dict)
        or document.get("incident_id") != incident_id
        or document.get("incident_version") != version
        or isinstance(document.get("incident_version"), bool)
    ):
        return result | {"verdict": "COMBINE_KEY_MISMATCH"}
    return result | {"verdict": "OK", "document": document}


def combine(export_dir: Path | str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Plan section 1 step 14. Returns (incidents sorted by (incident_id, version), report).

    `report["problems"]` lists the distinct reason codes; any problem makes the folder
    INCONSISTENT (and, inside `run`, the evidence set INCOMPLETE). CONSISTENT says only
    that the folder agrees with its own manifest: a version missing from both is not
    visible here; `run` catches it with the count and record cross-checks.
    `report["manifest_keys"]` counts every distinct key with a valid manifest line,
    whatever its file's verdict, for the cross-check against `inserted`.
    """
    directory = Path(export_dir)
    latest, info = _read_manifest(directory / "manifest.jsonl")
    conflicting = {
        (c["incident_id"], c["version"]) for c in info["conflicting_digests"]
    }
    checked = [
        _check_file(directory, latest[key], key in conflicting)
        for key in sorted(latest)
    ]
    incidents = [entry.pop("document") for entry in checked if entry["verdict"] == "OK"]
    problems = {entry["verdict"] for entry in checked if entry["verdict"] != "OK"}
    if info["invalid_lines"]:
        problems.add("COMBINE_MANIFEST_LINE_INVALID")
    report = {
        "export_dir": str(directory),
        "manifest": info,
        "manifest_keys": len(latest),
        "combined": len(incidents),
        "excluded": len(checked) - len(incidents),
        "keys": checked,
        "problems": sorted(problems),
        "export_folder": INCONSISTENT if problems else CONSISTENT,
    }
    return incidents, report


def records_cross_check(
    records_path: Path,
    exported: set[tuple[str, int]],
    *,
    writer_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Every record that names an (incident_id, incident_version) must name an exported key.

    Core names a record's version when it freezes it, not when the store accepts it, so a
    refused version can be named by a record and never exported. Counts only: no incident
    id or other record content is reported. The writer's summary line is not a record. A
    line that cannot be read (unparsable, torn, not an object, ill-typed version) is
    counted apart: it might name an unexported version, so the judge fails closed on it.

    It also re-reads the file as it is on disk after the writer closed (review F2):
    `summary_lines` counts the summary lines, `summary_is_last` says whether the last line
    is one, and `summary_matches_writer` whether the last summary line equals
    `writer_summary` (False when none is given). `records_checked` counts every other
    line; the judge compares it with the summary's `records`.
    """
    pieces = records_path.read_bytes().split(b"\n")
    torn = pieces.pop()  # b"" when the file ends with a newline
    report: dict[str, Any] = {
        "records_checked": 0,
        "records_naming_a_version": 0,
        "records_naming_unexported_version": 0,
        "unreadable_lines": 0,
        "summary_lines": 0,
        "summary_is_last": False,
        "summary_matches_writer": False,
    }
    lines = [(raw, True) for raw in pieces] + ([(torn, False)] if torn else [])
    last_summary: dict[str, Any] | None = None
    for raw, terminated in lines:
        try:
            # A torn last line is never read, even when it parses (review F5).
            entry = json.loads(raw) if terminated else None
        except ValueError:  # invalid JSON or invalid UTF-8
            entry = None
        is_summary = isinstance(entry, dict) and entry.get("kind") == "summary"
        report["summary_is_last"] = is_summary
        if is_summary:
            report["summary_lines"] += 1
            last_summary = entry
            continue
        report["records_checked"] += 1
        if not isinstance(entry, dict):
            report["unreadable_lines"] += 1
            continue
        incident_id, version = entry.get("incident_id"), entry.get("incident_version")
        if incident_id is None or version is None:
            continue  # names no incident, or a version not yet frozen: nothing to check
        if (
            not isinstance(incident_id, str)
            or isinstance(version, bool)
            or not isinstance(version, int)
        ):
            report["unreadable_lines"] += 1
            continue
        report["records_naming_a_version"] += 1
        if (incident_id, version) not in exported:
            report["records_naming_unexported_version"] += 1
    report["summary_matches_writer"] = (
        writer_summary is not None
        and last_summary is not None
        and last_summary == dict(writer_summary)
    )
    return report


def _json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
    ).encode()


def write_new(path: Path, data: bytes) -> None:
    """Write a new file and fsync it; an existing one is evidence and is never overwritten."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def write_combined(
    out_dir: Path, incidents: list[dict[str, Any]], report: dict[str, Any]
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    targets = (out_dir / "incidents.json", out_dir / "combine-report.json")
    existing = [p.name for p in targets if p.exists()]
    if existing:
        raise FileExistsError(f"refusing to overwrite {', '.join(existing)}")
    write_new(targets[0], _json_bytes(incidents))
    write_new(targets[1], _json_bytes(report))


# ----------------------------------------------------------------------------- judge


def _detection(counters: Mapping[str, Mapping[str, Any] | None]) -> dict[str, Any]:
    losses: list[dict[str, Any]] = []
    housekeeping: dict[str, Any] = {}
    for source in sorted(counters):
        values = counters[source] or {}
        for name in sorted(values):
            value = values[name]
            numeric = isinstance(value, int) and not isinstance(value, bool)
            if numeric and value == 0:
                continue
            label = _class_of(source, name) if numeric else None
            if label is None:
                losses.append(
                    {
                        "counter": f"{source}.{name}",
                        "value": value,
                        "reason": "UNCLASSIFIED_COUNTER",
                    }
                )
            elif label == LOSS:
                losses.append(
                    {"counter": f"{source}.{name}", "value": value, "reason": "LOSS"}
                )
            elif label == HOUSEKEEPING:
                housekeeping[f"{source}.{name}"] = value
    return {
        "detection_loss": bool(losses),
        "detection_losses": losses,
        "evidence_truncation_and_housekeeping": housekeeping,
    }


def _positive(values: Mapping[str, Any] | None, name: str) -> bool:
    return bool(values) and values.get(name, 0) != 0


def judge(facts: Mapping[str, Any]) -> dict[str, Any]:
    """Plan sections 4.3 and 4.4: a pure function over the run's facts and counters.

    The evidence set is COMPLETE only if every check passes. `detection_loss` answers a
    different question and is never merged into it."""
    reasons: set[str] = set()
    if facts.get("interrupted"):
        reasons.add("INTERRUPTED")
    if facts.get("harness_error"):
        reasons.add("HARNESS_ERROR")
    if facts.get("builder_error"):
        reasons.add("BUILDER_ERROR")
    for step in facts.get("end_step_failures") or {}:
        reasons.add(f"END_STEP_FAILED:{step}")

    summary = facts.get("writer_summary")
    breakdown = isinstance(summary, Mapping) and all(
        k in summary for k in ("lost", "pending", "write_failed")
    )
    if not breakdown or summary.get("recording_failures") != 0:
        reasons.add("RECORD_FILE_INCOMPLETE")

    counters = facts.get("counters") or {}
    # A replay that processed no event proves nothing, so it is never COMPLETE. When the
    # loop stopped early, its own reason above already says why; EMPTY_INPUT is only for
    # a run that read to the end of the file and found no event.
    stopped_early = (
        facts.get("interrupted")
        or facts.get("harness_error")
        or facts.get("builder_error")
    )
    if (
        not stopped_early
        and (counters.get("harness") or {}).get("events_processed") == 0
    ):
        reasons.add("EMPTY_INPUT")
    exported = counters.get("export")
    if exported is None:
        reasons.add("END_STEP_FAILED:export")
    else:
        if exported.get("failed", 0) != 0:
            reasons.add("EXPORT_FAILED")
        if exported.get("corrupt", 0) != 0:
            reasons.add("EXPORT_CORRUPT")

    published = counters.get("publish") or {}
    combined = facts.get("combine_report")
    if combined is None:
        reasons.add("END_STEP_FAILED:combine")
    else:
        reasons.update(combined.get("problems") or ())
        if combined.get("manifest_keys") != published.get("inserted"):
            reasons.add("EXPORT_COUNT_MISMATCH")

    checked = facts.get("records_cross_check")
    if checked is None:
        reasons.add("END_STEP_FAILED:records_cross_check")
    else:
        if checked.get("records_naming_unexported_version") != 0:
            reasons.add("RECORD_VERSION_NOT_EXPORTED")
        if checked.get("unreadable_lines") != 0:
            reasons.add("RECORD_FILE_INCOMPLETE")
        # Review F2: the file on disk, re-read after the writer closed, must be what the
        # writer wrote: exactly one summary line, the last one, equal to its summary, and
        # as many other lines as the summary counts records.
        on_disk_matches = (
            checked.get("summary_lines") == 1
            and checked.get("summary_is_last") is True
            and checked.get("summary_matches_writer") is True
            and isinstance(summary, Mapping)
            and checked.get("records_checked") == summary.get("records")
        )
        if not on_disk_matches:
            reasons.add("RECORD_FILE_INCOMPLETE")

    if _positive(published, "immutable_violations"):
        reasons.add("IMMUTABLE_VIOLATION")
    if _positive(published, "ack_errors"):
        reasons.add("ACK_REFUSED")
    if facts.get("pending_versions_at_end") != 0:
        reasons.add("VERSIONS_NOT_PERSISTED")

    store = counters.get("store")
    if store is None:
        reasons.add("END_STEP_FAILED:store_stats")
    elif store.get("corrupt", 0) != 0:
        reasons.add("STORE_CORRUPT_ROWS")

    return {
        "evidence_set": INCOMPLETE if reasons else COMPLETE,
        "reasons": sorted(reasons),
        **_detection(counters),
    }


# ----------------------------------------------------------------------------- run

LOG = logging.getLogger("recorder_harness")
REPO_ROOT = Path(os.path.realpath(__file__)).parents[2]
SYNTHETIC, MEASURED = "synthetic", "measured-replayed"
DECLARED = "declared by the operator, not verified by the harness"
SAMPLED = "after every event and every publish round"
RECORDER_SAMPLED = "after the drain of every publish round"
PILOT, OFFICIAL = "pilot", "official"
# Anas's decisions (2026-12-13): one round per second of event time and one after the
# last event, never depending on R; R is fixed before official runs.
PUBLISH_EVERY = timedelta(seconds=1)
DEFAULT_R = 1024
# The provenance to give M7 for this run's output (decision item 8).
M7_PROVENANCE = {SYNTHETIC: "synthetic", MEASURED: "replayed"}
_ENDPOINT = re.compile(r"^[a-z0-9-]+$")
_GIT_SHA = re.compile(r"[0-9a-f]{40}")
_SHA256_ARG = re.compile(r"[0-9a-f]{64}")
_MEASURED_ARGS = (
    "capture_date",
    "capture_host",
    "conversion_host",
    "conversion_python",
    "capture_sha256",
)


class Refused(Exception):
    """The run refuses to start before the run folder exists; nothing has been written."""


def read_events(path: Path) -> Iterator[bytes]:
    """The input lines, in file order (a seam for interrupt tests)."""
    with open(path, "rb") as handle:
        yield from handle


def git_state(root: Path) -> dict[str, Any]:
    """HEAD and whether the tree is dirty, read with git itself (no shell)."""
    try:
        head = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        ).stdout.strip()
        porcelain = subprocess.run(
            ["git", "-C", str(root), "status", "--porcelain"],
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return {"head": None, "dirty": None, "error": "git_unavailable"}
    return {"head": head, "dirty": bool(porcelain.strip()), "error": None}


def _utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_status(run_dir: Path, value: Mapping[str, Any]) -> None:
    """Replace run-status.json atomically (temp file, fsync, rename, fsync of the folder)."""
    temp = run_dir / "run-status.json.tmp"
    temp.unlink(missing_ok=True)
    write_new(temp, _json_bytes(value))
    os.replace(temp, run_dir / "run-status.json")
    _fsync_dir(run_dir)


def _left_behind(run_dir: Path) -> dict[str, list[str]]:
    """Every file and folder in the run folder besides the status file, sorted."""
    paths = sorted(run_dir.rglob("*"))
    names = [p.relative_to(run_dir).as_posix() for p in paths]
    return {
        "files_left_behind": [
            n for n, p in zip(names, paths) if not p.is_dir() and n != "run-status.json"
        ],
        "folders_left_behind": [n for n, p in zip(names, paths) if p.is_dir()],
    }


class _JsonLines(logging.Formatter):
    """One JSON object per line: time, level, logger and the formatted message only.

    The harness's own messages never include exception text or tracebacks (only
    exception type names). Core's log lines pass through as Core formats them; the
    harness does not control their content, which can include error text.
    """

    def format(self, record: logging.LogRecord) -> str:
        moment = datetime.fromtimestamp(record.created, UTC)
        return json.dumps(
            {
                "time": moment.isoformat(timespec="milliseconds").replace(
                    "+00:00", "Z"
                ),
                "level": record.levelname,
                "logger": record.name,
                "message": record.getMessage(),
            },
            ensure_ascii=False,
        )


def _limits(args: argparse.Namespace) -> tuple[StoreLimits, IncidentLimits]:
    """Plan section 4: rows are never delivered, so max_rows = max_pending_rows."""
    if _recorder_limit(args) < 1:
        raise ValueError("--max-suppression-records must be at least 1 (recording on)")
    store = StoreLimits(
        max_rows=args.max_pending_rows,
        max_pending_rows=args.max_pending_rows,
        max_pending_bytes=args.max_pending_bytes,
    )
    return store, IncidentLimits(max_suppression_records=_recorder_limit(args))


def _recorder_limit(args: argparse.Namespace) -> int:
    """R: as given, or the pilot default (an official run must give it)."""
    given = args.max_suppression_records
    return DEFAULT_R if given is None else given


def _check_git(args: argparse.Namespace) -> dict[str, Any]:
    """Plan rev 2 change 2, as decided: every non-synthetic run is strict."""
    state = git_state(REPO_ROOT)
    env = (os.environ.get("NEXUS_GIT_SHA") or "").strip().lower()
    record = {
        "head": state["head"],
        "dirty": state["dirty"],
        "allow_dirty_used": bool(args.allow_dirty and state["dirty"]),
        "nexus_git_sha_env": env or None,
        "error": state["error"],
    }
    if args.input_label == SYNTHETIC:
        return record
    if state["error"] or not state["head"]:
        raise Refused("git is unavailable: a measured run must name its commit")
    if state["dirty"] and not args.allow_dirty:
        raise Refused(
            "the git tree is dirty (--allow-dirty overrides; run.json marks it)"
        )
    if not _GIT_SHA.fullmatch(env) or env != state["head"]:
        raise Refused("NEXUS_GIT_SHA must be set to git HEAD: records carry it")
    return record


def _preflight(args: argparse.Namespace) -> dict[str, Any]:
    """Every refusal that needs no output; raises Refused before anything is written."""
    run_dir = Path(args.run_dir)
    if run_dir.exists() and (not run_dir.is_dir() or any(run_dir.iterdir())):
        raise Refused("the run folder must be new and empty")
    if not Path(args.events).is_file():
        raise Refused("--events is not a file")
    if not Path(args.manifests).is_dir():
        raise Refused("--manifests is not a folder")
    if not _ENDPOINT.fullmatch(args.endpoint_id):
        raise Refused("--endpoint-id must match ^[a-z0-9-]+$")
    try:
        store_limits, incident_limits = _limits(args)
    except ValueError as exc:
        raise Refused(str(exc)) from None
    if args.run_kind == OFFICIAL:
        # Decision item 6: R is fixed before official runs, identical across one set.
        if args.input_label != MEASURED:
            raise Refused("an official run needs measured input (synthetic is pilot)")
        if args.max_suppression_records is None:
            raise Refused("an official run must give --max-suppression-records (R)")
    if args.input_label == MEASURED:
        missing = [n for n in _MEASURED_ARGS if not (getattr(args, n) or "").strip()]
        if missing:
            flags = ", ".join("--" + n.replace("_", "-") for n in missing)
            raise Refused(f"a measured run needs {flags} (declared by the operator)")
        if not _SHA256_ARG.fullmatch(args.capture_sha256):
            raise Refused("--capture-sha256 must be 64 lowercase hex characters")
    return {"git": _check_git(args), "store": store_limits, "incident": incident_limits}


def _labels(args: argparse.Namespace) -> dict[str, str]:
    """Plan section 3."""
    if args.input_label == SYNTHETIC:
        return {
            "events": "synthetic",
            "manifests": "synthetic",
            "pipeline": "offline replay through real Core",
        }
    same_host = args.conversion_host.strip() == args.capture_host.strip()
    return {
        "capture": f"measured (lab VM, {args.capture_date}; {DECLARED})",
        "events": "adapter replay of the measured capture",
        "manifests": "measured (scenario writer)",
        "pipeline": "offline replay through real Core, not live",
        "conversion": (
            "on the capture host (declared by the operator)"
            if same_host
            else "converted off-host: hash and user attributes are not from the capture host"
        ),
        "command_line": (
            "main.py --replay omits command_line by default; no Linux rule reads it"
        ),
    }


def _declared(args: argparse.Namespace) -> dict[str, str] | None:
    if args.input_label != MEASURED:
        return None
    return {name: getattr(args, name) for name in _MEASURED_ARGS} | {"note": DECLARED}


def _source_text(
    args: argparse.Namespace, events_sha: str, labels: Mapping[str, str]
) -> str:
    lines = [
        "# Input of this run",
        "",
        f"- input label: `{args.input_label}`",
        (
            f"- events file given: `{args.events}` (copied verbatim to `input/events.jsonl`,"
            f" SHA-256 `{events_sha}`; the copy is what was processed)"
        ),
        f"- manifests given: `{args.manifests}` (every `*.json` copied verbatim to `manifests/`)",
        "",
        "## Labels",
        "",
        *[f"- {key}: {value}" for key, value in labels.items()],
    ]
    declared = _declared(args)
    if declared:
        lines += ["", f"## Metadata {DECLARED}", ""]
        lines += [f"- {k}: {v}" for k, v in declared.items() if k != "note"]
    if args.input_label == SYNTHETIC:
        lines += [
            "",
            "Synthetic events stay synthetic even though Core's output from them is real.",
        ]
    return "\n".join(lines) + "\n"


def _versions() -> dict[str, str]:
    out = {}
    for name in ("nexus-endpoint-core", "nexus-contracts", "pydantic", "jsonschema"):
        try:
            out[name] = metadata.version(name)
        except metadata.PackageNotFoundError:
            out[name] = "unknown"
    return out


class _Run:
    """One harness run (plan section 1 steps 1-15). Single-threaded; Core's calling contract."""

    def __init__(self, args: argparse.Namespace, checked: Mapping[str, Any]) -> None:
        self.args = args
        self.dir = Path(args.run_dir)
        self.git = checked["git"]
        self.store_limits: StoreLimits = checked["store"]
        self.incident_limits: IncidentLimits = checked["incident"]
        self.started = _utc_now()
        self.counters = {name: 0 for name in HARNESS_COUNTERS}
        self.published = {f.name: 0 for f in fields(PublishResult)}
        self.high_water = {"occurrence_records": 0, "occurrences_waiting": 0}
        self.next_due: datetime | None = None
        self.interrupted = False
        self.harness_error: str | None = None
        self.builder_error: str | None = None
        # The builder has no peak counter (decision item 6): tracked after each drain.
        self.recorder = {
            "drained_total": 0,
            "drained_max_per_round": 0,
            "pending_max": 0,
            "pending_at_end": None,
        }
        self.end_step_failures: dict[str, str] = {}
        self.pending_at_end: int | None = None
        self.export_report: dict[str, int] | None = None
        self.writer_summary: dict[str, Any] | None = None
        self.store_stats: dict[str, int] | None = None
        self.combine_report: dict[str, Any] | None = None
        self.records_check: dict[str, int] | None = None
        self.retained_at_end: list[str] | None = None
        self.store: IncidentStore | None = None
        self.log_handler: logging.Handler | None = None

    # ---------------------------------------------------------------- setup (steps 1-7)
    def start_logging(self) -> None:
        handler = logging.FileHandler(self.dir / "harness.log", encoding="utf-8")
        handler.setFormatter(_JsonLines())
        handler.setLevel(logging.INFO)
        root = logging.getLogger()
        self.previous_level = root.level
        root.addHandler(handler)
        root.setLevel(min(root.level or logging.WARNING, logging.INFO))
        self.log_handler = handler

    def stop_logging(self) -> None:
        if self.log_handler is not None:
            root = logging.getLogger()
            root.removeHandler(self.log_handler)
            root.setLevel(self.previous_level)
            self.log_handler.close()
            self.log_handler = None

    def copy_inputs(self) -> None:
        (self.dir / "input").mkdir(mode=0o700)
        write_new(self.dir / "input/events.jsonl", Path(self.args.events).read_bytes())
        (self.dir / "manifests").mkdir(mode=0o700)
        for item in sorted(Path(self.args.manifests).glob("*.json")):
            if item.is_file():
                write_new(self.dir / "manifests" / item.name, item.read_bytes())
        events_sha = _sha256_file(self.dir / "input/events.jsonl")
        text = _source_text(self.args, events_sha, _labels(self.args))
        write_new(self.dir / "input/SOURCE.md", text.encode("utf-8"))

    def build(self) -> None:
        rules = load_rules(self.args.rules, strict=True)
        self.graph = ProcessGraph()
        self.engine = RuleEngine(rules, endpoint_id=self.args.endpoint_id, strict=True)
        self.store = IncidentStore.open(
            self.dir / "store/incidents.db",
            self.store_limits,
            endpoint_id=self.args.endpoint_id,
            export_dir=self.dir / "export",
            on_corrupt="refuse",
        )
        self.builder = IncidentBuilder(
            self.engine,
            os="linux",
            limits=self.incident_limits,
            id_factory=self.store.new_incident_id,
            strict=False,  # decision item 1: explicit; the constructor default is True
        )
        self.publisher = Publisher(self.builder, self.store)
        self.producer = producer_metadata()
        self.writer = SuppressionRecordWriter(
            self.dir / "records.jsonl", self.builder, self.producer
        )

    # ---------------------------------------------------------------- loop (steps 8-9)
    def sample(self) -> Mapping[str, int]:
        sizes = self.builder.retained_sizes()
        for name in self.high_water:
            self.high_water[name] = max(self.high_water[name], sizes[name])
        return sizes

    def publish_round(self) -> None:
        """Step 9: Publisher.publish() (the only persist and ack), then writer.drain().
        A non-strict builder's flush does not raise IncidentFlushError."""
        self.counters["publish_rounds"] += 1
        result = self.publisher.publish()
        for name in self.published:
            self.published[name] += getattr(result, name)
        drained = self.writer.drain()
        pending = self.builder.pending_suppression_records()
        self.recorder["drained_total"] += drained
        self.recorder["drained_max_per_round"] = max(
            self.recorder["drained_max_per_round"], drained
        )
        self.recorder["pending_max"] = max(self.recorder["pending_max"], pending)
        self.recorder["pending_at_end"] = pending
        self.sample()

    def handle(self, line: bytes) -> None:
        self.counters["input_lines"] += 1
        try:
            event = HostEvent.model_validate_json(line)
        except ValueError:
            self.counters["input_lines_invalid"] += 1  # counted, never repaired
            return
        try:
            self.graph.apply(event)
        except ValueError:
            self.counters["events_apply_rejected"] += 1  # the graph is unchanged
            return
        result = self.engine.evaluate(self.graph, event)
        # Non-strict: an IncidentBuilderError here aborts the run (decision item 2).
        self.builder.process(self.graph, event, result)
        self.counters["events_processed"] += 1
        moment = parse_utc(event.timestamp_utc)
        self.sample()
        if self.next_due is None:
            self.next_due = moment + PUBLISH_EVERY
        if moment >= self.next_due:
            self.publish_round()
            self.next_due = moment + PUBLISH_EVERY

    def loop(self) -> None:
        try:
            for line in read_events(self.dir / "input/events.jsonl"):
                self.handle(line)
        except KeyboardInterrupt:
            self.interrupted = True
            LOG.warning("interrupted: input reading stopped")
        # Decision item 2: the builder refused an event; stop input, still end the run.
        except IncidentBuilderError as exc:
            self.builder_error = type(exc).__name__
            LOG.error("event loop stopped by %s", self.builder_error)
        # An unexpected error is handled like an interrupt (plan revision 3).
        except Exception as exc:  # noqa: BLE001
            self.harness_error = type(exc).__name__
            LOG.error("event loop stopped by %s", self.harness_error)

    # ---------------------------------------------------------------- end (steps 10-14)
    def end_step(self, name: str, action: Any) -> None:
        try:
            action()
        # Every end step still runs, whatever the previous one raised.
        except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001
            if isinstance(exc, KeyboardInterrupt):
                self.interrupted = True
            self.end_step_failures[name] = type(exc).__name__
            LOG.error("end step %s failed: %s", name, type(exc).__name__)

    def final_publish(self) -> None:
        """Step 10: exactly one round after the last event (decision item 5). Open
        incidents stay open: no closing version is made up (decision item 7)."""
        self.publish_round()
        self.pending_at_end = self.builder.state_sizes()["pending_versions"]

    def export(self) -> None:
        self.export_report = asdict(self.store.export_versions(self.dir / "export"))

    def close_writer(self) -> None:
        self.writer_summary = self.writer.close()

    def read_store_stats(self) -> None:
        self.store_stats = asdict(self.store.stats())

    def combine(self) -> None:
        incidents, report = combine(self.dir / "export")
        write_combined(self.dir, incidents, report)
        self.combine_report = report

    def cross_check_records(self) -> None:
        """After the writer is closed and the export combined: every version a record
        names must be among the manifest keys (whatever their file's verdict)."""
        if self.combine_report is None:
            raise RuntimeError("combine did not finish")
        keys = {(k["incident_id"], k["version"]) for k in self.combine_report["keys"]}
        report = records_cross_check(
            self.dir / "records.jsonl", keys, writer_summary=self.writer_summary
        )
        missing = report["records_naming_unexported_version"]
        if missing:
            LOG.error("%d records name a version that was not exported", missing)
        self.records_check = report

    def read_retained(self) -> None:
        self.retained_at_end = list(self.builder.incident_ids())

    def finish(self) -> None:
        self.end_step("final_publish", self.final_publish)
        # Guarded like every end step (review F10): if it raises, the value stays None.
        self.end_step("incidents_retained", self.read_retained)
        self.end_step("export", self.export)
        self.end_step("writer_close", self.close_writer)
        self.end_step("store_stats", self.read_store_stats)
        self.end_step("store_close", self.store.close)
        self.end_step("combine", self.combine)
        self.end_step("records_cross_check", self.cross_check_records)

    # ---------------------------------------------------------------- step 15
    def facts(self) -> dict[str, Any]:
        return {
            "interrupted": self.interrupted,
            "harness_error": self.harness_error,
            "builder_error": self.builder_error,
            "end_step_failures": self.end_step_failures,
            "writer_summary": self.writer_summary,
            "combine_report": self.combine_report,
            "records_cross_check": self.records_check,
            "pending_versions_at_end": self.pending_at_end,
            "counters": {
                "engine": asdict(self.engine.stats()),
                "builder": asdict(self.builder.stats()),
                "harness": dict(self.counters),
                "publish": dict(self.published),
                "store": self.store_stats,
                "export": self.export_report,
            },
        }

    def file_hashes(self) -> dict[str, str]:
        skip = {"run.json", "run-status.json", "run-status.json.tmp"}
        return {
            path.relative_to(self.dir).as_posix(): _sha256_file(path)
            for path in sorted(self.dir.rglob("*"))
            if path.is_file() and path.relative_to(self.dir).as_posix() not in skip
        }

    def record(
        self, facts: Mapping[str, Any], verdict: Mapping[str, Any]
    ) -> dict[str, Any]:
        cli = {k: v for k, v in vars(self.args).items() if k != "handler"}
        conversion = (
            f"{self.args.conversion_python} ({DECLARED})"
            if self.args.input_label == MEASURED
            else "not applicable (synthetic input)"
        )
        combined = self.combine_report or {}
        return {
            "harness": {
                "name": "endpoint-linux/tools/recorder_harness.py",
                "sha256": _sha256_file(Path(os.path.realpath(__file__))),
                "not_the_agent_loop": "lab evaluation driver; A8 replaces it for any live claim",
            },
            "started_utc": self.started,
            "finished_utc": _utc_now(),
            "git": self.git,
            "producer": self.producer,
            "python": {
                "harness": platform.python_version(),
                "implementation": sys.implementation.name,
                "conversion": conversion,
            },
            "packages": _versions(),
            "cli": cli,
            "labels": _labels(self.args),
            "operator_declared": _declared(self.args),
            # Decision item 6; the parameters are in "cli" and "limits".
            "run": {
                "kind": self.args.run_kind,
                "recorder_limit_r": self.incident_limits.max_suppression_records,
                "r_given_explicitly": self.args.max_suppression_records is not None,
                "capture_sha256": (
                    {"value": self.args.capture_sha256, "note": DECLARED}
                    if self.args.input_label == MEASURED
                    else None
                ),
                "harness_commit": self.git["head"],
                "m7_provenance": M7_PROVENANCE[self.args.input_label],
            },
            "limits": {
                "store": asdict(self.store_limits),
                "incident": asdict(self.incident_limits),
                "publish_every_seconds": PUBLISH_EVERY.total_seconds(),
                "publish_after_last_event": 1,
                "builder_strict": False,
                "engine_strict": True,
                "clock": "none (replay: event time only)",
            },
            "recorder": self.recorder | {"sampled": RECORDER_SAMPLED},
            "high_water": self.high_water
            | {
                "max_suppression_records": self.incident_limits.max_suppression_records,
                "sampled": SAMPLED,
            },
            "interrupted": self.interrupted,
            "harness_error": self.harness_error,
            "builder_error": self.builder_error,
            "end_step_failures": self.end_step_failures,
            "pending_versions_at_end": self.pending_at_end,
            "incidents_retained_at_end": self.retained_at_end,
            "export_report": self.export_report,
            "writer_summary": self.writer_summary,
            "combine": {
                key: combined.get(key)
                for key in ("manifest_keys", "combined", "excluded", "problems")
            },
            "records_cross_check": self.records_check,
            "counters": facts["counters"],
            "verdict": verdict,
            "files": self.file_hashes(),
            "not_covered": [
                "no Deliverer, no HTTP, no response code: nothing is sent or executed",
                "M7 is a separate command; quote its report with this run's evidence_set",
            ],
        }


def _run_command(args: argparse.Namespace) -> int:
    try:
        checked = _preflight(args)
    except Refused as why:
        print(json.dumps({"refused": str(why)}), file=sys.stderr)
        return EXIT_REFUSED
    run = _Run(args, checked)
    run.dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    run.dir.chmod(0o700)
    # Step 1: an honest "not finished" status exists before anything else. It carries
    # both SHAs and the dirty flag, so a killed run still names its commit.
    write_status(
        run.dir,
        {
            "status": "RUNNING",
            "evidence_set": INCOMPLETE,
            "reasons": ["run not finished"],
            "git": run.git,
        },
    )
    try:
        run.start_logging()
        run.copy_inputs()
        run.build()
    except Exception as exc:  # noqa: BLE001 - refused to start: the status says why
        refusal: dict[str, Any] = {
            "status": "REFUSED",
            "evidence_set": INCOMPLETE,
            "reasons": ["REFUSED_TO_START"],
            "error_type": type(exc).__name__,
            "git": run.git,
        }
        if run.store is not None:
            try:
                run.store.close()
            except Exception as closing:  # noqa: BLE001 - the refusal is still written
                refusal["store_close_error_type"] = type(closing).__name__
        run.stop_logging()
        # The harness never deletes anything: it lists what it left behind instead.
        refusal |= _left_behind(run.dir)
        write_status(run.dir, refusal)
        print(json.dumps({"refused": type(exc).__name__}), file=sys.stderr)
        return EXIT_REFUSED
    previous = signal.getsignal(signal.SIGTERM)

    def on_sigterm(signum: int, frame: Any) -> None:
        raise KeyboardInterrupt  # plan section 4.3: SIGTERM is handled like Ctrl-C

    signal.signal(signal.SIGTERM, on_sigterm)
    try:
        run.loop()
        run.finish()
    finally:
        signal.signal(signal.SIGTERM, previous)
    facts = run.facts()
    verdict = judge(facts)
    run.stop_logging()  # harness.log is complete before it is hashed
    write_new(run.dir / "run.json", _json_bytes(run.record(facts, verdict)))
    write_status(
        run.dir,
        {
            "status": "FINISHED",
            "evidence_set": verdict["evidence_set"],
            "reasons": verdict["reasons"],
            "detection_loss": verdict["detection_loss"],
        },
    )
    print(
        json.dumps(
            {"evidence_set": verdict["evidence_set"], "reasons": verdict["reasons"]}
        )
    )
    return EXIT_COMPLETE if verdict["evidence_set"] == COMPLETE else EXIT_INCOMPLETE


# ----------------------------------------------------------------------------- CLI


def _combine_command(args: argparse.Namespace) -> int:
    out_dir = Path(args.out_dir)
    if any(
        (out_dir / name).exists() for name in ("incidents.json", "combine-report.json")
    ):
        print(json.dumps({"refused": "output files already exist"}), file=sys.stderr)
        return EXIT_REFUSED
    incidents, report = combine(args.export_dir)
    write_combined(out_dir, incidents, report)
    print(
        json.dumps(
            {"export_folder": report["export_folder"], "reasons": report["problems"]}
        )
    )
    # 0 = CONSISTENT, 4 = INCONSISTENT. Never an evidence-set verdict (review F1).
    return EXIT_COMPLETE if report["export_folder"] == CONSISTENT else EXIT_INCOMPLETE


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="recorder_harness", description=__doc__.splitlines()[0]
    )
    commands = parser.add_subparsers(dest="command", required=True)
    combine_cmd = commands.add_parser(
        "combine", help="re-run the combine step on an existing export folder"
    )
    combine_cmd.add_argument("--export-dir", required=True, help="Core's export folder")
    combine_cmd.add_argument(
        "--out-dir",
        required=True,
        help="new folder for incidents.json and combine-report.json",
    )
    combine_cmd.set_defaults(handler=_combine_command)

    run_cmd = commands.add_parser("run", help="one harness run (plan section 1)")
    run_cmd.add_argument("--events", required=True, help="HostEvent JSON Lines")
    run_cmd.add_argument(
        "--manifests", required=True, help="folder of scenario manifests"
    )
    run_cmd.add_argument("--endpoint-id", required=True)
    run_cmd.add_argument("--run-dir", required=True, help="new, empty run folder")
    run_cmd.add_argument("--input-label", required=True, choices=[SYNTHETIC, MEASURED])
    run_cmd.add_argument("--rules", default=str(REPO_ROOT / "contracts/rules"))
    run_cmd.add_argument(
        "--run-kind",
        required=True,
        choices=[PILOT, OFFICIAL],
        help="official runs: measured input and an explicit R, fixed for the set",
    )
    run_cmd.add_argument(
        "--max-suppression-records",
        type=int,
        default=None,
        help=f"R, the recorder limit (pilot default {DEFAULT_R}; official: required)",
    )
    run_cmd.add_argument(
        "--max-pending-rows",
        type=int,
        default=20000,
        help="StoreLimits max_pending_rows and max_rows (nothing delivers rows)",
    )
    run_cmd.add_argument(
        "--max-pending-bytes",
        type=int,
        default=StoreLimits().max_pending_bytes,
        help="StoreLimits max_pending_bytes; every row stays pending",
    )
    run_cmd.add_argument(
        "--allow-dirty",
        action="store_true",
        help="let a measured run start on a dirty git tree (marked in run.json)",
    )
    for name in _MEASURED_ARGS:
        run_cmd.add_argument(
            "--" + name.replace("_", "-"), help=f"measured runs: {DECLARED}"
        )
    run_cmd.set_defaults(handler=_run_command)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
