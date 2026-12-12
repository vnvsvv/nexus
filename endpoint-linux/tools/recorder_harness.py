"""Recorder harness for M7 context-only evaluation (plan: claude-output m7/harness/plan.md,
revision 2 with the revision 3 reason codes and counter classification).

A small lab evaluation driver, not the agent loop (A8). This commit holds the two pure
parts: `combine` (plan section 1 step 14) rebuilds one incidents.json from Core's export
folder and checks every file against its manifest; `judge` (sections 4.3 and 4.4) decides
whether the evidence set is COMPLETE and, separately, whether a detection was lost.

Nothing here detects, builds incidents, responds or opens a socket.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import quote

COMPLETE, INCOMPLETE = "COMPLETE", "INCOMPLETE"
EXIT_COMPLETE, EXIT_REFUSED, EXIT_INCOMPLETE = 0, 1, 4

_SHA256 = re.compile(r"[0-9a-f]{64}")

# The harness's own counters (all start at 0).
HARNESS_COUNTERS: tuple[str, ...] = (
    "input_lines",
    "input_lines_invalid",
    "events_apply_rejected",
    "events_processed",
    "events_refused",
    "process_retries",
    "publish_rounds",
    "early_rounds",
    "final_rounds",
    "flush_errors",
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
        "harness": frozenset(
            {"input_lines_invalid", "events_apply_rejected", "events_refused"}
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
        "harness": frozenset(
            {
                "input_lines",
                "events_processed",
                "process_retries",
                "publish_rounds",
                "early_rounds",
                "final_rounds",
            }
        ),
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
        "harness": frozenset({"flush_errors"}),
        "publish": frozenset(
            {"refused", "store_errors", "immutable_violations", "ack_errors"}
        ),
        "store": frozenset(
            {
                "corrupt",
                "store_refused",
                "rejected_pruned",
                "export_failed",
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

    `report["problems"]` lists the distinct reason codes; any problem makes the evidence
    set INCOMPLETE. `report["manifest_keys"]` counts every distinct key with a valid
    manifest line, whatever its file's verdict, for the cross-check against `inserted`.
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
        "evidence_set": INCOMPLETE if problems else COMPLETE,
    }
    return incidents, report


def _json_bytes(value: Any) -> bytes:
    return (
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=1) + "\n"
    ).encode()


def write_new(path: Path, data: bytes) -> None:
    """Write a new file; an existing one is evidence and is never overwritten."""
    with open(path, "xb") as handle:
        handle.write(data)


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
    for step in facts.get("end_step_failures") or {}:
        reasons.add(f"END_STEP_FAILED:{step}")

    summary = facts.get("writer_summary")
    breakdown = isinstance(summary, Mapping) and all(
        k in summary for k in ("lost", "pending", "write_failed")
    )
    if not breakdown or summary.get("recording_failures") != 0:
        reasons.add("RECORD_FILE_INCOMPLETE")

    counters = facts.get("counters") or {}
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
            {"evidence_set": report["evidence_set"], "reasons": report["problems"]}
        )
    )
    return EXIT_COMPLETE if report["evidence_set"] == COMPLETE else EXIT_INCOMPLETE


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
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
