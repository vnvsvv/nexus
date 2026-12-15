"""Recorder harness (plan rev 2 + rev 3 codes): combine step and completeness judgement.

Every input here is SYNTHETIC: hand-made export folders built from the canonical contract
fixture, and hand-written counter dictionaries. No lab or live data.
"""

import ast
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from copy import deepcopy
from dataclasses import fields
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote

import pytest
from nexus_endpoint_core.engine import EngineStats
from nexus_endpoint_core.incident import (
    BuilderStats,
    IncidentBuilder,
    IncidentBuilderError,
)
from nexus_endpoint_core.publisher import PublishResult
from nexus_endpoint_core.store import ExportReport, IncidentStore, StoreStats
from nexus_eval.__main__ import main as m7_main

from nexus_contracts import HostEvent, Incident
from nexus_contracts.loader import validate_against_schema
from tools import recorder_harness as harness

ROOT = Path(__file__).resolve().parents[2]
L1_INCIDENT = ROOT / "contracts/fixtures/incident_linux_l1.json"
ID_A = "linux-vm-01:INC-20261115T100000-" + "a" * 32
ID_B = "linux-vm-01:INC-20261115T100000-" + "b" * 32


# --- hand-made export folders (the layout of Core's store.export_versions) ---


def document(incident_id, version):
    """SYNTHETIC: the L1 contract fixture under another id and version, as canonical bytes."""
    body = json.loads(L1_INCIDENT.read_text()) | {
        "incident_id": incident_id,
        "incident_version": version,
    }
    return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_name(incident_id, version):
    return f"{quote(incident_id, safe='')}.v{version}.json"


def manifest_line(incident_id, version, digest, state="pending"):
    entry = {
        "incident_id": incident_id,
        "version": version,
        "sha256": digest,
        "state": state,
        "server_status": None,
        "persisted_utc": "2026-11-15T10:00:00.000Z",
    }
    return json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n"


def export(directory, keys, *, lines=None):
    """Write each key's file and its manifest line; `lines` replaces the manifest text."""
    directory.mkdir(parents=True, exist_ok=True)
    text = ""
    for incident_id, version in keys:
        data = document(incident_id, version)
        (directory / file_name(incident_id, version)).write_bytes(data)
        text += manifest_line(incident_id, version, sha(data))
    (directory / "manifest.jsonl").write_text(text if lines is None else lines)
    return directory


def verdicts(report):
    return {(k["incident_id"], k["version"]): k["verdict"] for k in report["keys"]}


# --- combine ---


def test_combine_builds_a_sorted_list_and_checks_every_file(tmp_path):
    keys = [(ID_B, 1), (ID_A, 10), (ID_A, 2), (ID_A, 1)]
    incidents, report = harness.combine(export(tmp_path / "export", keys))
    assert [(i["incident_id"], i["incident_version"]) for i in incidents] == [
        (ID_A, 1),
        (ID_A, 2),
        (ID_A, 10),
        (ID_B, 1),
    ]
    assert report["problems"] == []
    assert report["manifest_keys"] == 4
    assert set(verdicts(report).values()) == {"OK"}
    for entry in report["keys"]:
        assert entry["sha256_expected"] == entry["sha256_actual"]
        assert entry["file"] == file_name(entry["incident_id"], entry["version"])


def test_latest_manifest_line_wins(tmp_path):
    data = document(ID_A, 1)
    lines = manifest_line(ID_A, 1, sha(data), "pending") + manifest_line(
        ID_A, 1, sha(data), "delivered"
    )
    directory = export(tmp_path / "export", [(ID_A, 1)], lines=lines)
    incidents, report = harness.combine(directory)
    assert len(incidents) == 1 and report["problems"] == []
    (entry,) = report["keys"]
    assert (entry["state"], entry["manifest_line"]) == ("delivered", 2)
    assert report["manifest"]["superseded_lines"] == 1


def test_missing_file_is_excluded_and_reported(tmp_path):
    directory = export(tmp_path / "export", [(ID_A, 1), (ID_B, 1)])
    (directory / file_name(ID_B, 1)).unlink()
    incidents, report = harness.combine(directory)
    assert [i["incident_id"] for i in incidents] == [ID_A]
    assert verdicts(report)[(ID_B, 1)] == "COMBINE_FILE_MISSING"
    assert report["problems"] == ["COMBINE_FILE_MISSING"]
    assert report["manifest_keys"] == 2  # the key still counts for the cross-check


def test_sha256_mismatch_is_excluded_and_reported(tmp_path):
    directory = export(tmp_path / "export", [(ID_A, 1)])
    target = directory / file_name(ID_A, 1)
    target.write_bytes(target.read_bytes().replace(b'"high"', b'"low"', 1))
    incidents, report = harness.combine(directory)
    assert incidents == []
    (entry,) = report["keys"]
    assert entry["verdict"] == "COMBINE_SHA256_MISMATCH"
    assert entry["sha256_expected"] != entry["sha256_actual"]
    assert report["problems"] == ["COMBINE_SHA256_MISMATCH"]


def test_two_manifest_lines_naming_different_digests_are_a_mismatch(tmp_path):
    data = document(ID_A, 1)
    lines = manifest_line(ID_A, 1, "0" * 64) + manifest_line(ID_A, 1, sha(data))
    incidents, report = harness.combine(
        export(tmp_path / "export", [(ID_A, 1)], lines=lines)
    )
    assert incidents == []
    assert report["problems"] == ["COMBINE_SHA256_MISMATCH"]


INVALID_LINES = {
    "torn_last_line": lambda good: good + good.rstrip("\n")[:40],
    "unparsable_middle": lambda good: '{"incident_id": \n' + good,
    "blank_line": lambda good: "\n" + good,
    "not_an_object": lambda good: "[1, 2]\n" + good,
    "version_is_text": lambda good: good.replace('"version":1', '"version":"1"') + good,
    "version_is_bool": lambda good: good.replace('"version":1', '"version":true')
    + good,
    "version_zero": lambda good: good.replace('"version":1', '"version":0') + good,
    "digest_not_64_hex": lambda good: good.replace('"sha256":"', '"sha256":"X') + good,
    "digest_uppercase": lambda good: good.replace(
        good.split('"sha256":"')[1][:64], good.split('"sha256":"')[1][:64].upper()
    )
    + good,
    "missing_id": lambda good: good.replace('"incident_id"', '"id"') + good,
}


@pytest.mark.parametrize("make", INVALID_LINES.values(), ids=INVALID_LINES)
def test_invalid_manifest_lines_are_reported(tmp_path, make):
    data = document(ID_A, 1)
    good = manifest_line(ID_A, 1, sha(data))
    directory = export(tmp_path / "export", [(ID_A, 1)], lines=make(good))
    incidents, report = harness.combine(directory)
    assert report["problems"] == ["COMBINE_MANIFEST_LINE_INVALID"]
    assert len(report["manifest"]["invalid_lines"]) == 1
    # The valid line is still combined; the invalid one is listed, never repaired.
    assert [(i["incident_id"], i["incident_version"]) for i in incidents] == [(ID_A, 1)]


def test_invalid_line_report_carries_no_line_content(tmp_path):
    secret = '{"incident_id": "SECRET-COMMAND-LINE'
    directory = export(tmp_path / "export", [(ID_A, 1)], lines=secret + "\n")
    _, report = harness.combine(directory)
    assert "SECRET" not in json.dumps(report)


@pytest.mark.parametrize(
    "field,value", [("incident_id", ID_B), ("incident_version", 2)]
)
def test_file_whose_id_or_version_differs_from_its_key(tmp_path, field, value):
    directory = tmp_path / "export"
    directory.mkdir()
    body = json.loads(document(ID_A, 1)) | {field: value}
    data = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    (directory / file_name(ID_A, 1)).write_bytes(data)
    (directory / "manifest.jsonl").write_text(manifest_line(ID_A, 1, sha(data)))
    incidents, report = harness.combine(directory)
    assert incidents == []
    assert verdicts(report)[(ID_A, 1)] == "COMBINE_KEY_MISMATCH"
    assert report["problems"] == ["COMBINE_KEY_MISMATCH"]


def test_file_that_is_not_a_json_object_is_a_key_mismatch(tmp_path):
    directory = tmp_path / "export"
    directory.mkdir()
    data = b"[1, 2]"
    (directory / file_name(ID_A, 1)).write_bytes(data)
    (directory / "manifest.jsonl").write_text(manifest_line(ID_A, 1, sha(data)))
    _, report = harness.combine(directory)
    assert report["problems"] == ["COMBINE_KEY_MISMATCH"]


@pytest.mark.parametrize("state", ["no_directory", "no_manifest", "empty_manifest"])
def test_empty_export_gives_an_empty_list(tmp_path, state):
    directory = tmp_path / "export"
    if state != "no_directory":
        directory.mkdir()
    if state == "empty_manifest":
        (directory / "manifest.jsonl").write_bytes(b"")
    incidents, report = harness.combine(directory)
    assert incidents == [] and report["problems"] == [] and report["manifest_keys"] == 0
    assert report["manifest"]["present"] is (state == "empty_manifest")


def test_combine_cli_writes_both_files_and_refuses_to_overwrite(tmp_path):
    directory = export(tmp_path / "export", [(ID_B, 1), (ID_A, 1)])
    out = tmp_path / "out"
    assert (
        harness.main(["combine", "--export-dir", str(directory), "--out-dir", str(out)])
        == 0
    )
    incidents = json.loads((out / "incidents.json").read_text())
    assert isinstance(incidents, list)
    assert [i["incident_id"] for i in incidents] == [ID_A, ID_B]
    report = json.loads((out / "combine-report.json").read_text())
    # combine judges the folder only, never the evidence set (review F1).
    assert report["export_folder"] == "CONSISTENT"
    assert "evidence_set" not in report
    before = (out / "incidents.json").read_bytes()
    assert (
        harness.main(["combine", "--export-dir", str(directory), "--out-dir", str(out)])
        == 1
    )
    assert (out / "incidents.json").read_bytes() == before


def test_combine_cli_exits_4_on_a_problem(tmp_path):
    directory = export(tmp_path / "export", [(ID_A, 1)])
    (directory / file_name(ID_A, 1)).unlink()
    out = tmp_path / "out"
    assert (
        harness.main(["combine", "--export-dir", str(directory), "--out-dir", str(out)])
        == 4
    )
    report = json.loads((out / "combine-report.json").read_text())
    assert (report["export_folder"], report["problems"]) == (
        "INCONSISTENT",
        ["COMBINE_FILE_MISSING"],
    )
    assert "evidence_set" not in report
    assert json.loads((out / "incidents.json").read_text()) == []


# --- completeness judgement (pure function over counters) ---


def zeros(cls):
    return {f.name: 0 for f in fields(cls)}


def complete_facts():
    """A run where every check passes: 3 versions inserted, exported and combined."""
    return {
        "interrupted": False,
        "harness_error": None,
        "end_step_failures": {},
        "writer_summary": {
            "kind": "summary",
            "records": 2,
            "recording_failures": 0,
            "lost": 0,
            "pending": 0,
            "write_failed": 0,
        },
        "combine_report": {"problems": [], "manifest_keys": 3},
        "records_cross_check": {
            "records_checked": 2,
            "records_naming_a_version": 2,
            "records_naming_unexported_version": 0,
            "unreadable_lines": 0,
            "summary_lines": 1,
            "summary_is_last": True,
            "summary_matches_writer": True,
        },
        "pending_versions_at_end": 0,
        "counters": {
            "engine": zeros(EngineStats) | {"events_received": 40, "rules_enabled": 3},
            "builder": zeros(BuilderStats) | {"versions_frozen": 3},
            "harness": {name: 0 for name in harness.HARNESS_COUNTERS}
            | {"input_lines": 40, "events_processed": 40},
            "publish": zeros(PublishResult) | {"flushed": 3, "inserted": 3, "acked": 3},
            "store": zeros(StoreStats) | {"rows": 3, "pending": 3},
            "export": zeros(ExportReport) | {"written": 3},
        },
    }


def test_all_checks_passing_is_complete():
    verdict = harness.judge(complete_facts())
    assert verdict == {
        "evidence_set": "COMPLETE",
        "reasons": [],
        "detection_loss": False,
        "detection_losses": [],
        "evidence_truncation_and_housekeeping": {},
    }


def test_zero_events_processed_is_incomplete_with_empty_input():
    facts = complete_facts()
    facts["counters"]["harness"]["events_processed"] = 0
    verdict = harness.judge(facts)
    assert verdict["evidence_set"] == "INCOMPLETE"
    assert verdict["reasons"] == ["EMPTY_INPUT"]


@pytest.mark.parametrize(
    "key,value,reason",
    [
        ("interrupted", True, "INTERRUPTED"),
        ("harness_error", "ValueError", "HARNESS_ERROR"),
        ("builder_error", "IncidentBuilderError", "BUILDER_ERROR"),
    ],
)
def test_a_loop_that_stopped_before_any_event_names_its_own_reason_not_empty_input(
    key, value, reason
):
    facts = complete_facts()
    facts["counters"]["harness"]["events_processed"] = 0
    facts[key] = value
    assert harness.judge(facts)["reasons"] == [reason]


def change(path, value):
    def apply(facts):
        target = facts
        for key in path[:-1]:
            target = target[key]
        target[path[-1]] = value
        return facts

    return apply


CONDITIONS = {
    "no_writer_summary": (change(["writer_summary"], None), "RECORD_FILE_INCOMPLETE"),
    "summary_without_breakdown": (
        change(
            ["writer_summary"],
            {"kind": "summary", "records": 2, "recording_failures": 1},
        ),
        "RECORD_FILE_INCOMPLETE",
    ),
    "recording_failure": (
        change(["writer_summary", "recording_failures"], 1),
        "RECORD_FILE_INCOMPLETE",
    ),
    "export_failed": (change(["counters", "export", "failed"], 1), "EXPORT_FAILED"),
    "export_corrupt": (change(["counters", "export", "corrupt"], 1), "EXPORT_CORRUPT"),
    "export_unknown": (change(["counters", "export"], None), "END_STEP_FAILED:export"),
    "combine_problem": (
        change(["combine_report", "problems"], ["COMBINE_SHA256_MISMATCH"]),
        "COMBINE_SHA256_MISMATCH",
    ),
    "combine_unknown": (change(["combine_report"], None), "END_STEP_FAILED:combine"),
    "count_mismatch": (
        change(["combine_report", "manifest_keys"], 2),
        "EXPORT_COUNT_MISMATCH",
    ),
    "immutable_violation": (
        change(["counters", "publish", "immutable_violations"], 1),
        "IMMUTABLE_VIOLATION",
    ),
    "ack_refused": (change(["counters", "publish", "ack_errors"], 1), "ACK_REFUSED"),
    "versions_pending": (
        change(["pending_versions_at_end"], 1),
        "VERSIONS_NOT_PERSISTED",
    ),
    "versions_unknown": (
        change(["pending_versions_at_end"], None),
        "VERSIONS_NOT_PERSISTED",
    ),
    "store_corrupt": (
        change(["counters", "store", "corrupt"], 1),
        "STORE_CORRUPT_ROWS",
    ),
    "store_unknown": (
        change(["counters", "store"], None),
        "END_STEP_FAILED:store_stats",
    ),
    "end_step_failed": (
        change(["end_step_failures"], {"writer_close": "OSError"}),
        "END_STEP_FAILED:writer_close",
    ),
    "interrupted": (change(["interrupted"], True), "INTERRUPTED"),
    "harness_error": (change(["harness_error"], "RuntimeError"), "HARNESS_ERROR"),
    "builder_error": (
        change(["builder_error"], "IncidentBuilderError"),
        "BUILDER_ERROR",
    ),
    "record_version_not_exported": (
        change(["records_cross_check", "records_naming_unexported_version"], 1),
        "RECORD_VERSION_NOT_EXPORTED",
    ),
    "unreadable_record_line": (
        change(["records_cross_check", "unreadable_lines"], 1),
        "RECORD_FILE_INCOMPLETE",
    ),
    "cross_check_unknown": (
        change(["records_cross_check"], None),
        "END_STEP_FAILED:records_cross_check",
    ),
    # Review F2: the file on disk must agree with the writer's summary.
    "no_summary_line_on_disk": (
        change(["records_cross_check", "summary_lines"], 0),
        "RECORD_FILE_INCOMPLETE",
    ),
    "two_summary_lines_on_disk": (
        change(["records_cross_check", "summary_lines"], 2),
        "RECORD_FILE_INCOMPLETE",
    ),
    "summary_not_the_last_line": (
        change(["records_cross_check", "summary_is_last"], False),
        "RECORD_FILE_INCOMPLETE",
    ),
    "summary_on_disk_differs": (
        change(["records_cross_check", "summary_matches_writer"], False),
        "RECORD_FILE_INCOMPLETE",
    ),
    "record_count_on_disk_differs": (
        change(["records_cross_check", "records_checked"], 1),
        "RECORD_FILE_INCOMPLETE",
    ),
    "file_check_fields_missing": (
        change(["records_cross_check"], {"records_naming_unexported_version": 0}),
        "RECORD_FILE_INCOMPLETE",
    ),
}


@pytest.mark.parametrize("apply,reason", CONDITIONS.values(), ids=CONDITIONS)
def test_each_condition_alone_makes_the_evidence_set_incomplete(apply, reason):
    verdict = harness.judge(apply(complete_facts()))
    assert verdict["evidence_set"] == "INCOMPLETE"
    assert reason in verdict["reasons"]
    # Only the publisher counters Anas lists are also a detection loss (decision item 4).
    assert verdict["detection_loss"] is (
        reason in {"IMMUTABLE_VIOLATION", "ACK_REFUSED"}
    )


def test_interrupted_never_ends_complete_even_when_every_other_check_passes():
    facts = complete_facts() | {"interrupted": True}
    assert harness.judge(facts)["reasons"] == ["INTERRUPTED"]


def test_a_refused_version_that_was_persisted_later_can_still_be_complete():
    """The evidence set can be complete; the refusal is still a detection loss."""
    facts = complete_facts()
    facts["counters"]["publish"]["refused"] = 2
    facts["counters"]["store"]["store_refused"] = 2
    verdict = harness.judge(facts)
    assert verdict["evidence_set"] == "COMPLETE"
    assert {"counter": "publish.refused", "value": 2, "reason": "LOSS"} in verdict[
        "detection_losses"
    ]


def anas_loss_counters():
    """Decision item 4: every counter that must set detection_loss when non-zero."""
    engine = [
        f.name
        for f in fields(EngineStats)
        if re.fullmatch(
            r"sequence_\w*(evicted|truncated|exhausted|unavailable)", f.name
        )
        or re.fullmatch(r"threshold_\w*_evicted", f.name)
    ] + ["threshold_events_late"]
    builder = [
        "matches_unrepresentable",
        "matches_unserializable",
        "matches_dropped_capacity",
        "repeats_unsupported",
        "build_errors",
    ]
    publish = ["refused", "store_errors", "immutable_violations", "ack_errors"]
    return (
        [("engine", n) for n in engine]
        + [("builder", n) for n in builder]
        + [("publish", n) for n in publish]
    )


def test_anas_loss_list_is_what_the_code_reads():
    names = anas_loss_counters()
    assert (
        len(names) == 17
    )  # 4 sequence + 3 threshold evicted + late; 5 builder; 4 publish
    for source, name in names:
        assert name in harness.CLASSIFICATION[harness.LOSS][source], (source, name)


@pytest.mark.parametrize(
    "source,name",
    anas_loss_counters(),
    ids=[f"{source}.{name}" for source, name in anas_loss_counters()],
)
def test_each_listed_counter_alone_sets_detection_loss(source, name):
    facts = complete_facts()
    facts["counters"][source][name] = 1
    verdict = harness.judge(facts)
    assert verdict["detection_loss"] is True
    assert {
        "counter": f"{source}.{name}",
        "value": 1,
        "reason": "LOSS",
    } in verdict["detection_losses"]


def test_judge_does_not_change_its_input():
    facts = complete_facts()
    before = deepcopy(facts)
    harness.judge(facts)
    assert facts == before


@pytest.mark.parametrize(
    "source,name",
    [
        ("engine", "threshold_events_late"),
        ("builder", "matches_dropped_capacity"),
        ("harness", "events_apply_rejected"),
    ],
)
def test_detection_loss_is_separate_from_the_evidence_set(source, name):
    facts = complete_facts()
    facts["counters"][source][name] = 3
    verdict = harness.judge(facts)
    assert verdict["evidence_set"] == "COMPLETE"
    assert verdict["detection_loss"] is True
    assert verdict["detection_losses"] == [
        {"counter": f"{source}.{name}", "value": 3, "reason": "LOSS"}
    ]


def test_an_unclassified_non_zero_counter_is_a_detection_loss():
    facts = complete_facts()
    facts["counters"]["engine"]["brand_new_counter"] = 1
    facts["counters"]["builder"]["another_new_one"] = 0  # zero: nothing to report
    verdict = harness.judge(facts)
    assert verdict["detection_losses"] == [
        {
            "counter": "engine.brand_new_counter",
            "value": 1,
            "reason": "UNCLASSIFIED_COUNTER",
        }
    ]
    assert verdict["detection_loss"] is True


def test_housekeeping_counters_are_shown_separately_and_are_not_a_loss():
    facts = complete_facts()
    facts["counters"]["builder"]["evidence_truncated"] = 2
    facts["counters"]["engine"]["seen_evicted"] = 5
    verdict = harness.judge(facts)
    assert verdict["detection_loss"] is False
    assert verdict["evidence_truncation_and_housekeeping"] == {
        "builder.evidence_truncated": 2,
        "engine.seen_evicted": 5,
    }


SOURCES = {
    "engine": EngineStats,
    "builder": BuilderStats,
    "publish": PublishResult,
    "store": StoreStats,
    "export": ExportReport,
}


@pytest.mark.parametrize("source", [*SOURCES, "harness"])
def test_every_counter_is_classified_exactly_once(source):
    """A new Core counter fails here until someone decides whether it is a loss."""
    names = (
        harness.HARNESS_COUNTERS
        if source == "harness"
        else [f.name for f in fields(SOURCES[source])]
    )
    for name in names:
        classes = [
            label
            for label, table in harness.CLASSIFICATION.items()
            if name in table.get(source, ())
        ]
        assert len(classes) == 1, f"{source}.{name}: {classes}"
    # And nothing is classified that does not exist.
    for label, table in harness.CLASSIFICATION.items():
        assert set(table.get(source, ())) <= set(names), (label, source)


# --- records cross-check (every version a record names must be exported) ---


def record_line(incident_id, version, **extra):
    """SYNTHETIC: only the fields the cross-check reads, plus whatever `extra` adds."""
    body = {"incident_id": incident_id, "incident_version": version} | extra
    return json.dumps(body, sort_keys=True) + "\n"


SUMMARY_LINE = json.dumps({"kind": "summary", "records": 0}) + "\n"


def test_cross_check_counts_records_naming_a_version_that_was_not_exported(tmp_path):
    path = tmp_path / "records.jsonl"
    path.write_text(
        record_line(ID_A, 1)
        + record_line(ID_A, 2)  # not exported
        + record_line(ID_B, 1)
        + record_line(ID_B, 1)  # the same unexported key twice counts twice
        + record_line(None, None)  # rejected / unsupported: names no incident
        + record_line(ID_A, None)  # names an incident, no version: not checked
        + SUMMARY_LINE
    )
    report = harness.records_cross_check(path, {(ID_A, 1)})
    assert report == {
        "records_checked": 6,
        "records_naming_a_version": 4,
        "records_naming_unexported_version": 3,
        "unreadable_lines": 0,
        "summary_lines": 1,
        "summary_is_last": True,
        "summary_matches_writer": False,  # no writer summary was given
    }
    # Counts only: never an incident id or any other record content.
    assert ID_A not in json.dumps(report) and ID_B not in json.dumps(report)


def test_cross_check_of_a_complete_record_file_finds_nothing(tmp_path):
    path = tmp_path / "records.jsonl"
    path.write_text(record_line(ID_A, 1) + record_line(ID_B, 3) + SUMMARY_LINE)
    report = harness.records_cross_check(path, {(ID_A, 1), (ID_B, 3), (ID_B, 4)})
    assert report["records_naming_unexported_version"] == 0
    assert report["records_naming_a_version"] == 2


@pytest.mark.parametrize(
    "bad",
    ["not json\n", "[1, 2]\n", record_line(ID_A, True), record_line(ID_A, "1")],
    ids=["unparsable", "not_an_object", "version_is_bool", "version_is_text"],
)
def test_cross_check_counts_lines_it_cannot_read(tmp_path, bad):
    """A line the check cannot read could name an unexported version: fail closed."""
    path = tmp_path / "records.jsonl"
    path.write_text(record_line(ID_A, 1) + bad + SUMMARY_LINE)
    report = harness.records_cross_check(path, {(ID_A, 1)})
    assert report["unreadable_lines"] == 1
    assert report["records_naming_a_version"] == 1


def test_cross_check_counts_a_torn_last_line(tmp_path):
    path = tmp_path / "records.jsonl"
    path.write_text(record_line(ID_A, 1) + record_line(ID_B, 1)[:20])
    report = harness.records_cross_check(path, {(ID_A, 1), (ID_B, 1)})
    assert (report["records_checked"], report["unreadable_lines"]) == (2, 1)


def test_cross_check_rejects_a_last_line_that_is_valid_json_but_has_no_newline(
    tmp_path,
):
    """Review F5: the line parses as JSON and names an exported version, so only the
    torn-line guard (no final newline), not the JSON parser, can count it unreadable."""
    path = tmp_path / "records.jsonl"
    torn = record_line(ID_B, 1).rstrip("\n")
    assert json.loads(torn) == {"incident_id": ID_B, "incident_version": 1}
    path.write_text(record_line(ID_A, 1) + torn)
    report = harness.records_cross_check(path, {(ID_A, 1), (ID_B, 1)})
    assert (report["records_checked"], report["unreadable_lines"]) == (2, 1)
    assert report["records_naming_a_version"] == 1


def writer_summary(records):
    return {
        "kind": "summary",
        "records": records,
        "recording_failures": 0,
        "lost": 0,
        "pending": 0,
        "write_failed": 0,
    }


def summary_text(records):
    """The writer's own line format (sorted keys, no spaces)."""
    body = json.dumps(writer_summary(records), sort_keys=True, separators=(",", ":"))
    return body + "\n"


@pytest.mark.parametrize(
    "text,expected",
    [
        (record_line(ID_A, 1) + summary_text(1), (1, True, True)),
        (record_line(ID_A, 1), (0, False, False)),
        (
            record_line(ID_A, 1) + summary_text(1) + record_line(ID_A, 1),
            (1, False, True),
        ),
        (summary_text(1) + record_line(ID_A, 1) + summary_text(1), (2, True, True)),
        (record_line(ID_A, 1) + summary_text(2), (1, True, False)),
        (record_line(ID_A, 1) + summary_text(1).rstrip("\n"), (0, False, False)),
    ],
    ids=[
        "one_summary_last_equal",
        "no_summary",
        "line_after_summary",
        "two_summaries",
        "summary_differs",
        "summary_without_newline",
    ],
)
def test_cross_check_reports_the_summary_line_on_disk(tmp_path, text, expected):
    """Review F2: what the judge needs to compare the file with the writer's summary."""
    path = tmp_path / "records.jsonl"
    path.write_text(text)
    report = harness.records_cross_check(
        path, {(ID_A, 1)}, writer_summary=writer_summary(1)
    )
    got = (
        report["summary_lines"],
        report["summary_is_last"],
        report["summary_matches_writer"],
    )
    assert got == expected


# =============================================================================== run
# Every event, process, PID, port and time below is SYNTHETIC (made up for the test).
# Core's output from them is real: the harness drives the real engine, builder, store,
# publisher and the real lab writer.

ENDPOINT = "linux-vm-01"
START = datetime(2026, 11, 15, 10, 0, 0, tzinfo=UTC)
PYTHON, BASH = "/usr/bin/python3.11", "/usr/bin/bash"
STORE_ID = re.compile(r"^linux-vm-01:INC-\d{8}T\d{6}-[0-9a-f]{32}$")


def stamp(seconds):
    moment = START + timedelta(seconds=seconds)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


class Story:
    """SYNTHETIC HostEvents in file order, and L2/L3 manifest steps for them."""

    def __init__(self):
        self.procs, self.events, self.count = {}, [], 0

    def proc(self, name, pid, binary, t, parent=None):
        self.procs[name] = {"pid": pid, "binary": binary, "start": t, "parent": parent}

    def event(self, kind, name, t, **extra):
        self.count += 1
        p = self.procs[name]
        body = {
            "event_id": f"{ENDPOINT}:evt-{self.count:012x}",
            "endpoint_id": ENDPOINT,
            "os": "linux",
            "timestamp_utc": stamp(t),
            "event_type": kind,
            "process_instance_id": f"{ENDPOINT}:{name}",
            "pid": p["pid"],
            "binary": p["binary"],
            "process_start_time_utc": stamp(p["start"]),
        }
        if p["parent"]:
            body["parent_process_instance_id"] = f"{ENDPOINT}:{p['parent']}"
            body["ppid"] = self.procs[p["parent"]]["pid"]
        self.events.append(HostEvent.model_validate(body | extra))

    def start(self, name, t=None):
        self.event("process_start", name, self.procs[name]["start"] if t is None else t)

    def connect(self, name, t, port, sport):
        network = {
            "protocol": "TCP",
            "direction": "outbound",
            "src_ip": "192.168.10.10",
            "src_port": sport,
            "dst_ip": "192.168.20.10",
            "dst_port": port,
        }
        self.event("network_connect", name, t, network=network)

    def proc_step(self, name, t):
        p = self.procs[name]
        return {
            "kind": "process",
            "pid": p["pid"],
            "binary": p["binary"],
            "observed_at_utc": stamp(t),
        }

    def conn_step(self, name, t, port, sport):
        return {
            "kind": "connection",
            "pid": self.procs[name]["pid"],
            "protocol": "TCP",
            "direction": "outbound",
            "src_ip": "192.168.10.10",
            "src_port": sport,
            "dst_ip": "192.168.20.10",
            "dst_port": port,
            "start_utc": stamp(t - 0.001),
            "end_utc": stamp(t + 0.001),
        }

    def lines(self):
        return [e.model_dump_json(exclude_none=True) for e in self.events]


def manifest(scenario, t0, t1, steps, ports):
    return {
        "scenario": scenario,
        "endpoint_id": ENDPOINT,
        "start_utc": stamp(t0),
        "end_utc": stamp(t1),
        "steps": steps,
        "planned_targets": [{"dst_ip": "192.168.20.10", "dst_port": p} for p in ports],
    }


def l3_story(binary=PYTHON, ports=30):
    """SYNTHETIC L3: one scanner, `ports` distinct ports 0.2 s apart. NX-LIN-002 fires at
    the 15th port; every further port is a repeat."""
    s = Story()
    s.proc("scan", 900, binary, 0.0)
    s.start("scan")
    steps = [s.proc_step("scan", 0.1)]
    for k in range(1, ports + 1):
        s.connect("scan", k / 5, 9099 + k, 50000 + k)
        steps.append(s.conn_step("scan", k / 5, 9099 + k, 50000 + k))
    return s, [manifest("L3", 0, 7, steps, [9099 + k for k in range(1, ports + 1)])]


def context_kept_story():
    """SYNTHETIC: the a4b "context kept" story (generate_a4b_fixtures.context_story with one
    scanner). R1 (beacon-a) is detected; R2 (beacon-b) repeats NX-LIN-003 under the same
    shell and Core merges it into R1's incident as context."""
    s = Story()
    s.proc("sh", 500, BASH, 0.0)
    s.proc("p1", 901, "/lab/bin/beacon-a", 1.0, "sh")
    s.proc("noise", 960, PYTHON, 2.0, "sh")
    s.proc("p2", 902, "/lab/bin/beacon-b", 30.0, "sh")
    s.start("sh")
    s.start("p1")
    s.connect("p1", 1.2, 9001, 50001)
    s.start("noise")
    for k in range(5):
        s.connect("noise", 2.0 + 0.05 * k, 7000 + k, 30000 + k)
    s.start("p2")
    s.connect("p2", 30.2, 9002, 50002)
    s.proc("scan0", 950, PYTHON, 40.0, "sh")
    s.start("scan0")
    for k in range(15):
        s.connect("scan0", 40.0 + 0.1 * (k + 1), 9100 + k, 52000 + k)
    s.start("sh", 600.0)  # moves event time on so the incident closes
    manifests = [
        manifest(
            "L2",
            0.5,
            8,
            [s.proc_step("p1", 1.1), s.conn_step("p1", 1.2, 9001, 50001)],
            [9001],
        ),
        manifest(
            "L2",
            29.5,
            37,
            [s.proc_step("p2", 30.1), s.conn_step("p2", 30.2, 9002, 50002)],
            [9002],
        ),
    ]
    return s, manifests


def two_roots_story():
    """SYNTHETIC: two unrelated L2 beacons, so two incidents; the second also repeats."""
    s = Story()
    s.proc("m1", 901, "/lab/bin/beacon-a", 0.0)
    s.proc("m2", 902, "/lab/bin/beacon-b", 20.0)
    s.start("m1")
    s.connect("m1", 0.2, 9001, 50001)
    s.start("m2")
    s.connect("m2", 20.2, 9002, 50002)
    s.connect("m2", 20.4, 9003, 50003)
    return s, []


def write_inputs(base, lines, manifests):
    base.mkdir(parents=True, exist_ok=True)
    events = base / "events.jsonl"
    events.write_text("".join(line + "\n" for line in lines))
    directory = base / "manifests"
    directory.mkdir()
    for index, item in enumerate(manifests):
        (directory / f"{index}.json").write_text(json.dumps(item))
    return events, directory


def run_harness(tmp_path, story, *extra, label="synthetic", lines=None):
    s, manifests = story
    events, directory = write_inputs(
        tmp_path / "in", s.lines() if lines is None else lines, manifests
    )
    run_dir = tmp_path / "run"
    argv = [
        "run",
        "--events",
        str(events),
        "--manifests",
        str(directory),
        "--endpoint-id",
        ENDPOINT,
        "--run-dir",
        str(run_dir),
        "--input-label",
        label,
        *([] if "--run-kind" in extra else ["--run-kind", "pilot"]),
        *extra,
    ]
    return harness.main(argv), run_dir


def status(run_dir):
    return json.loads((run_dir / "run-status.json").read_text())


def run_json(run_dir):
    return json.loads((run_dir / "run.json").read_text())


def summary_line(run_dir):
    return json.loads((run_dir / "records.jsonl").read_text().splitlines()[-1])


def m7(run_dir):
    out = run_dir / "m7"
    argv = [
        "compare",
        "--incidents",
        str(run_dir / "incidents.json"),
        "--manifests",
        str(run_dir / "manifests"),
        "--suppression-records",
        str(run_dir / "records.jsonl"),
        "--out",
        str(out / "report.md"),
        "--json-out",
        str(out / "report.json"),
        "--provenance",
        "synthetic",
    ]
    out.mkdir()
    code = m7_main(argv)
    return code, json.loads((out / "report.json").read_text()) if code == 0 else None


# --- real Core, real store (synthetic events) ---


def test_l3_end_to_end_is_complete_and_m7_reads_it(tmp_path):
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 0
    assert status(run_dir) == {
        "status": "FINISHED",
        "evidence_set": "COMPLETE",
        "reasons": [],
        "detection_loss": False,
    }
    record = run_json(run_dir)
    combined, published = record["combine"], record["counters"]["publish"]
    assert combined["manifest_keys"] == published["inserted"] > 0
    assert combined["problems"] == []
    # Each exported file's bytes hash to the SHA-256 Core stored for it.
    for line in (run_dir / "export/manifest.jsonl").read_text().splitlines():
        entry = json.loads(line)
        data = (
            run_dir
            / "export"
            / harness.export_file_name(entry["incident_id"], entry["version"])
        ).read_bytes()
        assert hashlib.sha256(data).hexdigest() == entry["sha256"]
    incidents = json.loads((run_dir / "incidents.json").read_text())
    assert len(incidents) == published["inserted"]
    for incident in incidents:
        Incident.model_validate(incident)
        assert validate_against_schema("incident", incident) == []
        assert STORE_ID.fullmatch(
            incident["incident_id"]
        )  # id_factory = store.new_incident_id
    assert record["writer_summary"]["recording_failures"] == 0
    assert record["writer_summary"]["records"] > 0  # the repeats after the 15th port
    assert summary_line(run_dir) == record["writer_summary"]
    # Every record names an exported version (the reasons above are empty too).
    assert record["records_cross_check"] == {
        "records_checked": record["writer_summary"]["records"],
        "records_naming_a_version": record["writer_summary"]["records"],
        "records_naming_unexported_version": 0,
        "unreadable_lines": 0,
        "summary_lines": 1,
        "summary_is_last": True,
        "summary_matches_writer": True,
    }
    code, report = m7(run_dir)
    assert code == 0
    assert [r["status"] for r in report["runs"]] == ["EVALUATED"]


def one_event_story():
    """SYNTHETIC: one process start and nothing else (no incident can form)."""
    s = Story()
    s.proc("solo", 900, PYTHON, 0.0)
    s.start("solo")
    return s, []


@pytest.mark.parametrize(
    "lines",
    [[], ["", "", ""], ["   ", "\t"]],
    ids=["empty_file", "blank_lines", "blank_whitespace"],
)
def test_a_replay_with_zero_events_is_incomplete_with_empty_input(tmp_path, lines):
    code, run_dir = run_harness(tmp_path, l3_story(), lines=lines)
    assert code == 4
    shown = status(run_dir)
    assert shown["status"] == "FINISHED"
    assert shown["evidence_set"] == "INCOMPLETE"
    assert shown["reasons"] == ["EMPTY_INPUT"]
    record = run_json(run_dir)
    assert record["counters"]["harness"]["events_processed"] == 0
    # Unchanged behaviour: the harness counts each blank line as an invalid input line,
    # and that counter is a detection loss. An empty file has no lines to count.
    assert record["counters"]["harness"]["input_lines"] == len(lines)
    assert shown["detection_loss"] is bool(lines)
    assert record["verdict"]["reasons"] == ["EMPTY_INPUT"]
    # The status and end steps still ran: nothing was invented.
    assert record["end_step_failures"] == {}
    assert record["combine"]["manifest_keys"] == 0
    assert (run_dir / "incidents.json").read_text().strip() == "[]"


def test_a_replay_with_one_valid_event_is_still_complete(tmp_path):
    code, run_dir = run_harness(tmp_path, one_event_story())
    assert code == 0
    assert status(run_dir)["evidence_set"] == "COMPLETE"
    assert status(run_dir)["reasons"] == []
    assert run_json(run_dir)["counters"]["harness"]["events_processed"] == 1


def test_run_json_records_provenance_limits_and_hashes(tmp_path):
    code, run_dir = run_harness(
        tmp_path,
        l3_story(),
        "--max-pending-bytes",
        "5000000",
        "--max-suppression-records",
        "64",
    )
    assert code == 0
    record = run_json(run_dir)
    assert record["labels"]["events"] == "synthetic"
    assert record["labels"]["pipeline"] == "offline replay through real Core"
    assert record["python"]["harness"].startswith("3.")
    assert record["python"]["conversion"] == "not applicable (synthetic input)"
    assert record["limits"]["store"]["max_pending_bytes"] == 5000000
    assert (
        record["limits"]["store"]["max_pending_rows"]
        == record["limits"]["store"]["max_rows"]
        == 20000
    )
    assert record["limits"]["incident"]["max_suppression_records"] == 64
    assert record["limits"]["publish_every_seconds"] == 1.0
    assert record["cli"]["max_pending_bytes"] == 5000000
    assert record["git"]["head"] and "dirty" in record["git"]
    assert record["high_water"]["max_suppression_records"] == 64
    assert record["high_water"]["occurrence_records"] >= 1
    assert record["counters"]["harness"]["publish_rounds"] >= 1
    # Decision item 6: kind, R, capture hash, harness commit; parameters are in "cli".
    assert record["run"] == {
        "kind": "pilot",
        "recorder_limit_r": 64,
        "r_given_explicitly": True,
        "capture_sha256": None,
        "harness_commit": record["git"]["head"],
        "m7_provenance": "synthetic",
    }
    # The builder has no peak counter: the harness tracks drained and pending itself.
    recorder = record["recorder"]
    assert recorder["drained_total"] == record["writer_summary"]["records"] > 0
    assert 0 < recorder["drained_max_per_round"] <= recorder["drained_total"]
    assert recorder["pending_max"] >= recorder["pending_at_end"] == 0
    assert recorder["sampled"] == "after the drain of every publish round"
    assert record["export_report"]["failed"] == record["export_report"]["corrupt"] == 0
    hashed = record["files"]
    for name in (
        "input/events.jsonl",
        "manifests/0.json",
        "records.jsonl",
        "incidents.json",
        "combine-report.json",
        "export/manifest.jsonl",
        "store/incidents.db",
        "harness.log",
    ):
        assert (
            hashed[name] == hashlib.sha256((run_dir / name).read_bytes()).hexdigest()
        ), name
    # The processed input is a byte copy of the given file.
    assert (run_dir / "input/events.jsonl").read_bytes() == (
        tmp_path / "in/events.jsonl"
    ).read_bytes()
    assert "synthetic" in (run_dir / "input/SOURCE.md").read_text()


def test_context_kept_story_gives_a_certified_context_only_from_real_records(tmp_path):
    """Neither the records nor the incidents are hand-written stand-ins."""
    code, run_dir = run_harness(tmp_path, context_kept_story())
    assert code == 0, status(run_dir)
    record = run_json(run_dir)
    assert record["writer_summary"]["recording_failures"] == 0
    lines = [
        json.loads(x) for x in (run_dir / "records.jsonl").read_text().splitlines()[:-1]
    ]
    assert any(
        r["disposition"] == "merged" and r["evidence"] == "complete" for r in lines
    )
    code, report = m7(run_dir)
    assert code == 0
    rows = {r["manifest"]["name"]: r for r in report["runs"]}
    assert rows["0.json"]["status"] == "EVALUATED"
    assert rows["1.json"]["status"] == "CONTEXT_ONLY"
    assert "provisional" not in rows["1.json"]
    assert report["suppression_record_input"]["records_file_complete"] is True


def test_real_store_full_is_incomplete(tmp_path):
    code, run_dir = run_harness(tmp_path, two_roots_story(), "--max-pending-rows", "1")
    assert code == 4
    record = run_json(run_dir)
    assert record["counters"]["publish"]["refused"] > 0
    assert record["pending_versions_at_end"] > 0
    reasons = status(run_dir)["reasons"]
    assert {"VERSIONS_NOT_PERSISTED", "RECORD_VERSION_NOT_EXPORTED"} <= set(reasons)
    assert status(run_dir)["evidence_set"] == "INCOMPLETE"
    # Core names a record's version when it FREEZES it, not when the store accepts it: the
    # repeat's record is written naming a version that was refused and never exported.
    exported = {
        (i["incident_id"], i["incident_version"])
        for i in json.loads((run_dir / "incidents.json").read_text())
    }
    named = [
        json.loads(x) for x in (run_dir / "records.jsonl").read_text().splitlines()[:-1]
    ]
    assert named and all(
        (r["incident_id"], r["incident_version"]) not in exported for r in named
    )
    # The harness itself now catches it, by count only.
    assert record["records_cross_check"]["records_naming_unexported_version"] == len(
        named
    )


def test_real_export_failure_is_incomplete(tmp_path, monkeypatch):
    """A different file already at an export target: Core refuses to overwrite it."""
    persisted, original_persist, original_export = (
        [],
        IncidentStore.persist,
        IncidentStore.export_versions,
    )

    def spy_persist(self, batch):
        batch = list(batch)
        persisted.extend((p.incident_id, p.version) for p in batch)
        return original_persist(self, batch)

    def export_with_a_stranger(self, dest, **kwargs):
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        incident_id, version = persisted[0]
        (dest / harness.export_file_name(incident_id, version)).write_bytes(
            b"not the stored bytes"
        )
        return original_export(self, dest, **kwargs)

    monkeypatch.setattr(IncidentStore, "persist", spy_persist)
    monkeypatch.setattr(IncidentStore, "export_versions", export_with_a_stranger)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    assert run_json(run_dir)["export_report"]["failed"] == 1
    assert "EXPORT_FAILED" in status(run_dir)["reasons"]


def test_real_eviction_is_incomplete_and_the_high_water_mark_is_reported(tmp_path):
    """A /lab/bin/ scanner: after the 15th port every connect repeats NX-LIN-002 AND
    NX-LIN-003 in one process() call, so a one-record buffer must evict."""
    code, run_dir = run_harness(
        tmp_path, l3_story(binary="/lab/bin/scan-sim"), "--max-suppression-records", "1"
    )
    assert code == 4
    record = run_json(run_dir)
    assert record["writer_summary"]["lost"] >= 1
    assert "RECORD_FILE_INCOMPLETE" in status(run_dir)["reasons"]
    assert record["high_water"] == {
        "occurrence_records": 1,
        "occurrences_waiting": record["high_water"]["occurrences_waiting"],
        "max_suppression_records": 1,
        "sampled": "after every event and every publish round",
    }


# --- refusals ---


def test_refuses_a_run_folder_that_is_not_empty(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir()
    (run_dir / "records.jsonl").write_text("")
    s, manifests = l3_story()
    events, directory = write_inputs(tmp_path / "in", s.lines(), manifests)
    argv = [
        "run",
        "--events",
        str(events),
        "--manifests",
        str(directory),
        "--endpoint-id",
        ENDPOINT,
        "--run-dir",
        str(run_dir),
        "--input-label",
        "synthetic",
        "--run-kind",
        "pilot",
    ]
    assert harness.main(argv) == 1
    assert sorted(p.name for p in run_dir.iterdir()) == ["records.jsonl"]


@pytest.mark.parametrize(
    "extra",
    [
        ["--run-kind", "official"],  # synthetic input
        ["--run-kind", "official", "--max-suppression-records", "1024"],
    ],
    ids=["no_explicit_r", "explicit_r"],
)
def test_an_official_run_refuses_synthetic_input(tmp_path, extra):
    code, run_dir = run_harness(tmp_path, l3_story(), *extra)
    assert code == 1
    assert not run_dir.exists()


@pytest.mark.parametrize(
    "flag", [["--strict"], ["--publish-every-seconds", "5"], ["--run-kind", "draft"]]
)
def test_removed_or_unknown_options_are_rejected(tmp_path, flag):
    with pytest.raises(SystemExit) as stop:
        run_harness(tmp_path, l3_story(), *flag)
    assert stop.value.code == 2


def test_run_kind_is_required(tmp_path):
    s, manifests = l3_story()
    events, directory = write_inputs(tmp_path / "in", s.lines(), manifests)
    argv = ["run", "--events", str(events), "--manifests", str(directory)]
    argv += ["--endpoint-id", ENDPOINT, "--run-dir", str(tmp_path / "run")]
    with pytest.raises(SystemExit) as stop:
        harness.main([*argv, "--input-label", "synthetic"])
    assert stop.value.code == 2


def test_status_file_is_written_first_and_says_running(tmp_path, monkeypatch):
    """The first status already carries both SHAs and the dirty flag."""
    monkeypatch.setattr(harness, "git_state", fake_git(dirty=True))
    monkeypatch.setenv("NEXUS_GIT_SHA", "2" * 40)  # synthetic: recorded, not refused
    seen = []
    original = harness.read_events

    def watching(path):
        seen.append(status(path.parent.parent))
        yield from original(path)

    monkeypatch.setattr(harness, "read_events", watching)
    code, _ = run_harness(tmp_path, l3_story())
    assert code == 0
    assert seen == [
        {
            "status": "RUNNING",
            "evidence_set": "INCOMPLETE",
            "reasons": ["run not finished"],
            "git": {
                "head": GIT_SHA,
                "dirty": True,
                "allow_dirty_used": False,
                "nexus_git_sha_env": "2" * 40,
                "error": None,
            },
        }
    ]


def tree(run_dir):
    """Every path under the run folder with its bytes (None for a folder)."""
    return {
        p.relative_to(run_dir).as_posix(): None if p.is_dir() else p.read_bytes()
        for p in sorted(run_dir.rglob("*"))
    }


def test_a_store_that_cannot_open_refuses_and_lists_what_it_left(tmp_path, monkeypatch):
    from nexus_endpoint_core.store import StoreLocked

    def locked(*args, **kwargs):
        raise StoreLocked("locked")

    monkeypatch.setattr(IncidentStore, "open", locked)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 1
    final = status(run_dir)
    assert final | {"git": None} == {
        "status": "REFUSED",
        "evidence_set": "INCOMPLETE",
        "reasons": ["REFUSED_TO_START"],
        "error_type": "StoreLocked",
        "git": None,
        "files_left_behind": [
            "harness.log",
            "input/SOURCE.md",
            "input/events.jsonl",
            "manifests/0.json",
        ],
        "folders_left_behind": ["input", "manifests"],
    }
    assert final["git"]["head"]
    assert (
        not (run_dir / "records.jsonl").exists() and not (run_dir / "run.json").exists()
    )


def test_a_refusal_after_the_store_opened_deletes_nothing(tmp_path, monkeypatch):
    """The writer fails after Core created the store: everything stays and is listed."""

    def no_writer(*args, **kwargs):
        raise OSError("cannot create records.jsonl")

    monkeypatch.setattr(harness, "SuppressionRecordWriter", no_writer)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 1
    final = status(run_dir)
    assert final["error_type"] == "OSError"
    left = tree(run_dir)
    assert "store/incidents.db" in final["files_left_behind"]
    # The list is exactly what is on disk (besides the status file itself).
    assert final["files_left_behind"] == sorted(
        name
        for name, data in left.items()
        if data is not None and name != "run-status.json"
    )
    assert final["folders_left_behind"] == sorted(
        name for name, data in left.items() if data is None
    )


GIT_SHA = "1" * 40
MEASURED = [
    "--capture-date",
    "2026-12-01",
    "--capture-host",
    "linux-vm-01",
    "--conversion-host",
    "linux-vm-01",
    "--conversion-python",
    "3.11.18",
]
CAPTURE_SHA = "c" * 64  # SYNTHETIC: stands for the declared hash of a capture
CAPTURE = ["--capture-sha256", CAPTURE_SHA]
MEASURED = MEASURED + CAPTURE


def fake_git(dirty=False, head=GIT_SHA, error=None):
    return lambda root: {"head": head, "dirty": dirty, "error": error}


@pytest.mark.parametrize(
    "git,env,extra",
    [
        (fake_git(dirty=True), GIT_SHA, MEASURED),  # dirty tree
        (fake_git(), "2" * 40, MEASURED),  # NEXUS_GIT_SHA is not HEAD
        (fake_git(), None, MEASURED),  # NEXUS_GIT_SHA unset
        (fake_git(head=None, error="git_unavailable"), GIT_SHA, MEASURED),
        (fake_git(), GIT_SHA, MEASURED[:6] + CAPTURE),  # conversion Python missing
        (fake_git(), GIT_SHA, MEASURED[:8]),  # capture SHA-256 not declared
        (fake_git(), GIT_SHA, MEASURED[:8] + ["--capture-sha256", "x" * 64]),
        (fake_git(), GIT_SHA, MEASURED[:8] + ["--capture-sha256", "c" * 63]),
        (fake_git(), GIT_SHA, [*MEASURED, "--run-kind", "official"]),  # R not given
    ],
    ids=[
        "dirty",
        "sha_differs",
        "sha_unset",
        "no_git",
        "metadata_missing",
        "capture_sha_missing",
        "capture_sha_not_hex",
        "capture_sha_short",
        "official_without_explicit_r",
    ],
)
def test_a_measured_run_refuses_before_writing_anything(
    tmp_path, monkeypatch, git, env, extra
):
    monkeypatch.setattr(harness, "git_state", git)
    if env is None:
        monkeypatch.delenv("NEXUS_GIT_SHA", raising=False)
    else:
        monkeypatch.setenv("NEXUS_GIT_SHA", env)
    code, run_dir = run_harness(tmp_path, l3_story(), *extra, label="measured-replayed")
    assert code == 1
    assert not run_dir.exists()


def test_allow_dirty_runs_a_measured_input_and_marks_it(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "git_state", fake_git(dirty=True))
    monkeypatch.setenv("NEXUS_GIT_SHA", GIT_SHA)
    code, run_dir = run_harness(
        tmp_path, l3_story(), *MEASURED, "--allow-dirty", label="measured-replayed"
    )
    assert code == 0
    record = run_json(run_dir)
    assert record["git"] | {"error": None} == {
        "head": GIT_SHA,
        "dirty": True,
        "allow_dirty_used": True,
        "nexus_git_sha_env": GIT_SHA,
        "error": None,
    }
    assert record["labels"]["pipeline"] == "offline replay through real Core, not live"
    declared = record["operator_declared"]
    assert declared["note"] == "declared by the operator, not verified by the harness"
    assert declared["conversion_python"] == "3.11.18"
    assert (
        record["python"]["conversion"]
        == "3.11.18 (declared by the operator, not verified by the harness)"
    )
    assert (
        record["labels"]["conversion"]
        == "on the capture host (declared by the operator)"
    )
    source = (run_dir / "input/SOURCE.md").read_text()
    assert "declared by the operator, not verified by the harness" in source
    assert record["run"]["m7_provenance"] == "replayed"  # decision item 8


def test_an_official_measured_run_records_kind_r_and_capture_hash(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(harness, "git_state", fake_git())
    monkeypatch.setenv("NEXUS_GIT_SHA", GIT_SHA)
    code, run_dir = run_harness(
        tmp_path,
        l3_story(),
        *MEASURED,
        "--run-kind",
        "official",
        "--max-suppression-records",
        "512",
        label="measured-replayed",
    )
    assert code == 0
    record = run_json(run_dir)
    assert record["run"] == {
        "kind": "official",
        "recorder_limit_r": 512,
        "r_given_explicitly": True,
        "capture_sha256": {
            "value": CAPTURE_SHA,
            "note": "declared by the operator, not verified by the harness",
        },
        "harness_commit": GIT_SHA,
        "m7_provenance": "replayed",
    }
    assert record["limits"]["incident"]["max_suppression_records"] == 512
    assert CAPTURE_SHA in (run_dir / "input/SOURCE.md").read_text()


def test_a_pilot_run_without_r_uses_the_default_and_says_so(tmp_path):
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 0
    run = run_json(run_dir)["run"]
    assert (run["recorder_limit_r"], run["r_given_explicitly"]) == (1024, False)


def test_a_measured_conversion_off_host_is_labelled(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "git_state", fake_git())
    monkeypatch.setenv("NEXUS_GIT_SHA", GIT_SHA)
    extra = MEASURED[:4] + ["--conversion-host", "laptop", *MEASURED[6:]]
    code, run_dir = run_harness(tmp_path, l3_story(), *extra, label="measured-replayed")
    assert code == 0
    assert run_json(run_dir)["labels"]["conversion"] == (
        "converted off-host: hash and user attributes are not from the capture host"
    )


def test_a_dirty_tree_is_only_recorded_for_a_synthetic_run(tmp_path, monkeypatch):
    monkeypatch.setattr(harness, "git_state", fake_git(dirty=True))
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 0
    assert run_json(run_dir)["git"]["dirty"] is True
    assert run_json(run_dir)["git"]["allow_dirty_used"] is False


# --- fault injection ---


def test_a_failing_drain_makes_the_record_file_incomplete(tmp_path, monkeypatch):
    def broken(self):
        raise RuntimeError("drain failed")

    monkeypatch.setattr(IncidentBuilder, "drain_suppression_records", broken)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    summary = summary_line(run_dir)
    assert "lost" not in summary and summary["recording_failures"] >= 1
    assert "RECORD_FILE_INCOMPLETE" in status(run_dir)["reasons"]


def test_harness_log_never_holds_a_traceback_or_exception_text(tmp_path, monkeypatch):
    """Review F4: the writer logs this failure with LOG.exception (exc_info set). The log
    keeps the message but never the traceback or the exception's text."""

    def broken(self):
        raise RuntimeError("SECRET-DRAIN-TEXT")

    monkeypatch.setattr(IncidentBuilder, "drain_suppression_records", broken)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    log = (run_dir / "harness.log").read_text()
    assert "drain_suppression_records failed" in log  # the failure was logged
    assert "Traceback" not in log
    assert "SECRET-DRAIN-TEXT" not in log
    assert "RuntimeError" not in log
    for line in log.splitlines():
        assert set(json.loads(line)) == {"time", "level", "logger", "message"}


def edit_records_after_close(monkeypatch, edit):
    """Change records.jsonl on disk right after the writer closed it (review F2)."""
    original = harness._Run.close_writer

    def close_then_edit(self):
        original(self)
        path = self.dir / "records.jsonl"
        lines = path.read_bytes().splitlines(keepends=True)
        assert len(lines) >= 3  # records, then the summary: the edits need both
        path.write_bytes(edit(lines))

    monkeypatch.setattr(harness._Run, "close_writer", close_then_edit)


RECORD_FILE_EDITS = {
    "summary_line_removed": lambda lines: b"".join(lines[:-1]),
    "one_record_line_removed": lambda lines: b"".join(lines[1:]),
    "extra_line_after_the_summary": lambda lines: b"".join(lines + lines[:1]),
    "extra_record_line_before_the_summary": lambda lines: b"".join(
        lines[:-1] + lines[:1] + lines[-1:]
    ),
    # Valid-looking but truncated: the summary line parses, its newline is missing.
    "torn_last_line": lambda lines: b"".join(lines)[:-1],
}


@pytest.mark.parametrize("edit", RECORD_FILE_EDITS.values(), ids=RECORD_FILE_EDITS)
def test_a_record_file_that_differs_from_the_writer_summary_is_incomplete(
    tmp_path, monkeypatch, edit
):
    edit_records_after_close(monkeypatch, edit)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    final = status(run_dir)
    assert final["evidence_set"] == "INCOMPLETE"
    assert "RECORD_FILE_INCOMPLETE" in final["reasons"]


def drop_last_exported_version(export_dir):
    """Delete the newest manifest line AND its file: the folder still agrees with itself."""
    manifest = export_dir / "manifest.jsonl"
    lines = manifest.read_bytes().splitlines(keepends=True)
    last = json.loads(lines[-1])
    (
        export_dir / harness.export_file_name(last["incident_id"], last["version"])
    ).unlink()
    manifest.write_bytes(b"".join(lines[:-1]))


def test_combine_never_says_complete_for_an_export_missing_a_whole_version(
    tmp_path, monkeypatch, capsys
):
    """Review F1: combine cannot see a version gone from both the folder and the
    manifest, so it labels the folder, never the evidence set; `run` catches it."""
    code, run_dir = run_harness(tmp_path / "complete", l3_story())
    assert code == 0
    damaged = tmp_path / "export"
    shutil.copytree(run_dir / "export", damaged)
    drop_last_exported_version(damaged)
    capsys.readouterr()
    code = harness.main(
        ["combine", "--export-dir", str(damaged), "--out-dir", str(tmp_path / "out")]
    )
    printed = capsys.readouterr().out
    report_text = (tmp_path / "out/combine-report.json").read_text()
    assert code == 0  # 0 = CONSISTENT: the folder agrees with its own manifest
    assert json.loads(printed.splitlines()[-1]) == {
        "export_folder": "CONSISTENT",
        "reasons": [],
    }
    assert "COMPLETE" not in printed and "COMPLETE" not in report_text
    assert "evidence_set" not in printed and "evidence_set" not in report_text

    # The same damage inside `run` (after Core's export, before combine): INCOMPLETE.
    original = harness._Run.export

    def export_then_damage(self):
        original(self)
        drop_last_exported_version(self.dir / "export")

    monkeypatch.setattr(harness._Run, "export", export_then_damage)
    code, run_dir = run_harness(tmp_path / "damaged", l3_story())
    assert code == 4
    final = status(run_dir)
    assert final["evidence_set"] == "INCOMPLETE"
    assert "EXPORT_COUNT_MISMATCH" in final["reasons"]
    assert (
        json.loads((run_dir / "combine-report.json").read_text())["export_folder"]
        == "CONSISTENT"
    )  # the folder alone looks fine; the run says otherwise


def test_the_event_crossing_a_second_is_processed_before_its_publish_round(
    tmp_path, monkeypatch
):
    """Review F6: L3 events are 0.2 s apart from 0.0 s. The event at 1.0 s is the first
    one at least 1 s after the first event; it goes through the builder first, then the
    round runs, so that round already holds what the 1.0 s event changed."""
    order = []
    process, publish = IncidentBuilder.process, harness.Publisher.publish

    def spy_process(self, graph, event, result):
        order.append(event.timestamp_utc)
        return process(self, graph, event, result)

    def spy_publish(self):
        order.append("publish")
        return publish(self)

    monkeypatch.setattr(IncidentBuilder, "process", spy_process)
    monkeypatch.setattr(harness.Publisher, "publish", spy_publish)
    code, _ = run_harness(tmp_path, l3_story())
    assert code == 0
    first = order.index("publish")
    assert order[:first] == [stamp(k / 5) for k in range(6)]  # 0.0 ... 1.0 s
    assert order[first - 1] == stamp(1.0)
    assert order[first + 1] == stamp(1.2)


def test_reading_the_retained_incidents_is_a_guarded_end_step(tmp_path, monkeypatch):
    """Review F10: if it raises, every later end step still runs and the run ends."""

    def broken(self):
        raise RuntimeError("SECRET-RETAINED")

    monkeypatch.setattr(IncidentBuilder, "incident_ids", broken)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    final = status(run_dir)
    assert (final["status"], final["reasons"]) == (
        "FINISHED",
        ["END_STEP_FAILED:incidents_retained"],
    )
    record = run_json(run_dir)
    assert record["end_step_failures"] == {"incidents_retained": "RuntimeError"}
    assert record["incidents_retained_at_end"] is None  # unknown, not guessed
    assert summary_line(run_dir)["kind"] == "summary"
    assert (run_dir / "incidents.json").exists()
    assert record["records_cross_check"] is not None
    assert b"SECRET-RETAINED" not in (run_dir / "harness.log").read_bytes()


def test_a_refused_ack_makes_the_run_incomplete(tmp_path, monkeypatch):
    def refuse(self, pending):
        raise IncidentBuilderError("refused")

    monkeypatch.setattr(IncidentBuilder, "ack", refuse)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    assert run_json(run_dir)["counters"]["publish"]["ack_errors"] > 0
    assert {"ACK_REFUSED", "VERSIONS_NOT_PERSISTED"} <= set(status(run_dir)["reasons"])


def test_a_corrupt_export_report_makes_the_run_incomplete(tmp_path, monkeypatch):
    monkeypatch.setattr(
        IncidentStore,
        "export_versions",
        lambda self, dest, **kw: ExportReport(corrupt=1),
    )
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    assert "EXPORT_CORRUPT" in status(run_dir)["reasons"]


def test_an_end_step_that_raises_does_not_stop_the_others(tmp_path, monkeypatch):
    def broken(self, dest, **kwargs):
        raise OSError("disk gone")

    monkeypatch.setattr(IncidentStore, "export_versions", broken)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    assert "END_STEP_FAILED:export" in status(run_dir)["reasons"]
    assert summary_line(run_dir)["kind"] == "summary"  # the writer was still closed
    assert (run_dir / "incidents.json").exists()  # combine still ran
    assert run_json(run_dir)["end_step_failures"] == {"export": "OSError"}


def test_a_failing_records_cross_check_is_an_end_step_failure(tmp_path, monkeypatch):
    def broken(path, keys, **kwargs):
        raise OSError("SECRET-PATH unreadable")

    monkeypatch.setattr(harness, "records_cross_check", broken)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    assert status(run_dir)["reasons"] == ["END_STEP_FAILED:records_cross_check"]
    record = run_json(run_dir)
    assert record["records_cross_check"] is None
    assert b"SECRET-PATH" not in (run_dir / "harness.log").read_bytes()


def interrupting(after, action):
    """`read_events` that runs `action` once `after` lines were read (also after the last)."""

    def events(path):
        number = 0
        with open(path, "rb") as handle:
            for number, line in enumerate(handle, 1):
                yield line
                if number == after:
                    action()
        if number < after:
            action()

    return events


def interrupt():
    raise KeyboardInterrupt


@pytest.mark.parametrize(
    "action",
    [interrupt, lambda: os.kill(os.getpid(), signal.SIGTERM)],
    ids=["ctrl_c", "sigterm"],
)
def test_an_interrupt_still_publishes_exports_and_closes(tmp_path, monkeypatch, action):
    before = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(harness, "read_events", interrupting(20, action))
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    final = status(run_dir)
    assert final["evidence_set"] == "INCOMPLETE" and "INTERRUPTED" in final["reasons"]
    record = run_json(run_dir)
    assert record["interrupted"] is True
    assert record["counters"]["harness"]["input_lines"] == 20
    assert summary_line(run_dir)["kind"] == "summary"
    assert (
        record["counters"]["publish"]["inserted"] > 0
    )  # the 15-port detection was published
    assert (
        record["combine"]["manifest_keys"] == record["counters"]["publish"]["inserted"]
    )
    assert signal.getsignal(signal.SIGTERM) == before  # the handler is restored


def test_an_interrupt_with_every_check_passing_is_still_incomplete(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(
        harness, "read_events", interrupting(99, interrupt)
    )  # after the last line
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    assert status(run_dir)["reasons"] == ["INTERRUPTED"]


def test_an_unexpected_loop_error_is_a_harness_error_without_its_text(
    tmp_path, monkeypatch
):
    def fail():
        raise RuntimeError("SECRET-COMMAND-LINE")

    monkeypatch.setattr(harness, "read_events", interrupting(20, fail))
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    assert "HARNESS_ERROR" in status(run_dir)["reasons"]
    assert run_json(run_dir)["harness_error"] == "RuntimeError"
    assert summary_line(run_dir)["kind"] == "summary"
    for path in run_dir.rglob("*"):
        if path.is_file():
            assert b"SECRET-COMMAND-LINE" not in path.read_bytes(), path


def test_invalid_lines_and_rejected_events_are_counted_never_repaired(tmp_path):
    s, manifests = l3_story()
    lines = s.lines()
    bad_time = json.loads(lines[1]) | {
        "event_id": f"{ENDPOINT}:evt-ffffffffffff",
        "timestamp_utc": "not-a-time",
    }
    lines[1:1] = ["not json", json.dumps({"event_id": "x"}), json.dumps(bad_time), ""]
    code, run_dir = run_harness(tmp_path, (s, manifests), lines=lines)
    assert code == 0  # the evidence set is complete; the losses are reported separately
    record = run_json(run_dir)
    harness_counters = record["counters"]["harness"]
    assert (
        harness_counters["input_lines_invalid"],
        harness_counters["events_apply_rejected"],
    ) == (3, 1)
    assert status(run_dir)["detection_loss"] is True
    assert {
        "counter": "harness.input_lines_invalid",
        "value": 3,
        "reason": "LOSS",
    } in record["verdict"]["detection_losses"]


def test_a_builder_error_aborts_the_run_and_still_runs_every_end_step(
    tmp_path, monkeypatch
):
    """Decision item 2: non-strict, an IncidentBuilderError from process() stops input
    (no round, no retry); INCOMPLETE, exit 4; the end steps and the status still run."""
    original = IncidentBuilder.process

    def refusing(self, graph, event, result):
        if result.matches:  # the 15th distinct port: line 16 of the L3 input
            raise IncidentBuilderError("SECRET-RULE-TEXT")
        return original(self, graph, event, result)

    monkeypatch.setattr(IncidentBuilder, "process", refusing)
    code, run_dir = run_harness(tmp_path, l3_story())
    assert code == 4
    final = status(run_dir)
    assert (final["status"], final["evidence_set"]) == ("FINISHED", "INCOMPLETE")
    assert final["reasons"] == ["BUILDER_ERROR"]
    record = run_json(run_dir)
    assert record["builder_error"] == "IncidentBuilderError"
    assert record["harness_error"] is None and record["end_step_failures"] == {}
    harness_counters = record["counters"]["harness"]
    assert (harness_counters["input_lines"], harness_counters["events_processed"]) == (
        16,
        15,
    )
    assert summary_line(run_dir)["kind"] == "summary"  # the writer was closed
    assert (run_dir / "incidents.json").exists()  # export and combine ran
    for path in run_dir.rglob("*"):
        if path.is_file():
            assert b"SECRET-RULE-TEXT" not in path.read_bytes(), path


def test_core_is_built_as_decided_and_without_a_clock(tmp_path, monkeypatch):
    """Decision items 1 and 3: rules and engine strict, the builder non-strict passed
    explicitly (the constructor default is True), and no clock= anywhere (replay mode).
    """
    calls = {}

    def spying(name, real):
        def spy(*args, **kwargs):
            calls[name] = kwargs
            return real(*args, **kwargs)

        return spy

    for name in ("load_rules", "RuleEngine", "IncidentBuilder"):
        monkeypatch.setattr(harness, name, spying(name, getattr(harness, name)))
    code, _ = run_harness(tmp_path, l3_story())
    assert code == 0
    assert calls["load_rules"]["strict"] is True
    assert calls["RuleEngine"]["strict"] is True
    assert calls["IncidentBuilder"]["strict"] is False
    for name in ("RuleEngine", "IncidentBuilder"):
        assert "clock" not in calls[name], name


def test_no_call_in_the_harness_passes_a_clock():
    keywords = {
        keyword.arg
        for node in ast.walk(ast.parse(SOURCE))
        if isinstance(node, ast.Call)
        for keyword in node.keywords
    }
    assert "clock" not in keywords


def test_publishes_once_per_second_of_event_time_and_once_after_the_last_event(
    tmp_path, monkeypatch
):
    """Decision item 5. L3 events run from 0.0 s to 6.0 s of event time: rounds at
    1, 2, 3, 4, 5 and 6 s, then one after the last event. Every publish is followed by a
    drain; the writer's close drains once more. No early round, whatever R is."""
    order = []
    publish, drain = harness.Publisher.publish, harness.SuppressionRecordWriter.drain

    def spy_publish(self):
        order.append("publish")
        return publish(self)

    def spy_drain(self):
        order.append("drain")
        return drain(self)

    monkeypatch.setattr(harness.Publisher, "publish", spy_publish)
    monkeypatch.setattr(harness.SuppressionRecordWriter, "drain", spy_drain)
    code, run_dir = run_harness(tmp_path, l3_story(), "--max-suppression-records", "2")
    assert order == ["publish", "drain"] * 7 + ["drain"]
    # An R too small for one second of repeats is not rescued by an extra round: Core
    # evicts, and the run says so. R must be sized (and fixed) before official runs.
    assert code == 4
    assert status(run_dir)["reasons"] == ["RECORD_FILE_INCOMPLETE"]
    assert run_json(run_dir)["writer_summary"]["lost"] >= 1
    assert run_json(run_dir)["counters"]["harness"]["publish_rounds"] == 7


def test_every_version_is_exported(tmp_path, monkeypatch):
    """No incident or state filter: Core's default, every state but corrupt (a corrupt
    row cannot be exported faithfully and makes the run INCOMPLETE on its own)."""
    seen, original = [], IncidentStore.export_versions

    def spy(self, dest, **kwargs):
        seen.append(kwargs)
        return original(self, dest, **kwargs)

    monkeypatch.setattr(IncidentStore, "export_versions", spy)
    code, _ = run_harness(tmp_path, l3_story())
    assert code == 0
    assert seen == [{}]


# --- the real command line, in a child process ---


def cli(*argv):
    """`python tools/recorder_harness.py ...` from endpoint-linux, as an operator runs it."""
    command = [sys.executable, "tools/recorder_harness.py", *argv]
    env = os.environ | {"PYTHONPATH": str(ROOT / "endpoint-linux")}
    return command, {"cwd": ROOT / "endpoint-linux", "env": env}


def run_args(events, manifests, run_dir):
    return [
        "run",
        "--events",
        str(events),
        "--manifests",
        str(manifests),
        "--endpoint-id",
        ENDPOINT,
        "--run-dir",
        str(run_dir),
        "--input-label",
        "synthetic",
        "--run-kind",
        "pilot",
    ]


def busy_lines(n):
    """SYNTHETIC: one process, n connects 1 ms apart to 10 ports (several seconds of work)."""
    s = Story()
    s.proc("noise", 960, PYTHON, 0.0)
    s.start("noise")
    s.connect("noise", 0.001, 7000, 30000)
    start, connect = s.lines()
    template = json.loads(connect)
    lines = [start]
    for k in range(n):
        network = template["network"] | {
            "dst_port": 7000 + k % 10,
            "src_port": 30000 + k % 20000,
        }
        lines.append(
            json.dumps(
                template
                | {
                    "event_id": f"{ENDPOINT}:evt-{k + 2:012x}",
                    "timestamp_utc": stamp(0.001 * (k + 1)),
                    "network": network,
                }
            )
        )
    return lines


def test_sigkill_leaves_running_incomplete_and_no_summary(tmp_path):
    """A real child process killed inside its event loop: no handler can run."""
    events, manifests = write_inputs(tmp_path / "in", busy_lines(60000), [])
    run_dir = tmp_path / "run"
    command, options = cli(*run_args(events, manifests, run_dir))
    child = subprocess.Popen(
        command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **options
    )
    try:
        deadline = time.monotonic() + 60
        # The writer's file is created last in setup, right before the event loop.
        while not (run_dir / "records.jsonl").exists():
            assert child.poll() is None, "the harness ended before its loop started"
            assert time.monotonic() < deadline, "the harness never reached its loop"
            time.sleep(0.01)
        assert child.poll() is None  # still working through 60000 events
        child.send_signal(signal.SIGKILL)
        child.wait(timeout=30)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()
    assert child.returncode == -signal.SIGKILL
    assert status(run_dir) == {
        "status": "RUNNING",
        "evidence_set": "INCOMPLETE",
        "reasons": ["run not finished"],
        "git": status(run_dir)["git"],
    }
    assert b'"kind":"summary"' not in (run_dir / "records.jsonl").read_bytes()
    assert not (run_dir / "run.json").exists()
    assert not (run_dir / "incidents.json").exists()


def test_command_line_end_to_end_then_refuses_the_same_folder(tmp_path):
    s, manifests = l3_story()
    events, directory = write_inputs(tmp_path / "in", s.lines(), manifests)
    run_dir = tmp_path / "run"
    command, options = cli(*run_args(events, directory, run_dir))
    first = subprocess.run(
        command, check=False, capture_output=True, text=True, timeout=300, **options
    )
    assert first.returncode == 0, first.stderr
    assert json.loads(first.stdout.splitlines()[-1]) == {
        "evidence_set": "COMPLETE",
        "reasons": [],
    }
    assert status(run_dir)["status"] == "FINISHED"
    for name in (
        "run-status.json",
        "run.json",
        "harness.log",
        "input/events.jsonl",
        "input/SOURCE.md",
        "manifests/0.json",
        "store/incidents.db",
        "export/manifest.jsonl",
        "incidents.json",
        "combine-report.json",
        "records.jsonl",
    ):
        assert (run_dir / name).is_file(), name
    assert summary_line(run_dir)["recording_failures"] == 0
    assert not (run_dir / "run-status.json.tmp").exists()

    def snapshot():
        return {
            name: (data, (run_dir / name).stat().st_mtime_ns)
            for name, data in tree(run_dir).items()
        }

    before = snapshot()
    second = subprocess.run(
        command, check=False, capture_output=True, text=True, timeout=300, **options
    )
    assert second.returncode == 1
    assert json.loads(second.stderr.splitlines()[-1]) == {
        "refused": "the run folder must be new and empty"
    }
    assert second.stdout == ""
    assert snapshot() == before  # not one byte or timestamp changed


# --- static guards (plan sections 1 and 7) ---

SOURCE = Path(harness.__file__).read_text()


def test_the_harness_never_acknowledges_persists_or_flushes_itself():
    """Only Publisher.publish acknowledges and persists (plan section 1 step 6)."""
    called = {
        node.func.attr
        for node in ast.walk(ast.parse(SOURCE))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    }
    assert not called & {"ack", "persist", "resolve", "flush"}


def test_the_harness_imports_no_network_delivery_or_response_code():
    imported = set()
    for node in ast.walk(ast.parse(SOURCE)):
        if isinstance(node, ast.Import):
            imported |= {alias.name for alias in node.names}
        elif isinstance(node, ast.ImportFrom):
            imported |= {node.module or ""} | {
                f"{node.module}.{a.name}" for a in node.names
            }
    forbidden = (
        "httpx",
        "socket",
        "requests",
        "urllib.request",
        "http.client",
        "transport",
        "Deliverer",
        "response",
    )
    assert not [name for name in imported if any(word in name for word in forbidden)]
