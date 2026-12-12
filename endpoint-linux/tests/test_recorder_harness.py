"""Recorder harness (plan rev 2 + rev 3 codes): combine step and completeness judgement.

Every input here is SYNTHETIC: hand-made export folders built from the canonical contract
fixture, and hand-written counter dictionaries. No lab or live data.
"""

import hashlib
import json
from copy import deepcopy
from dataclasses import fields
from pathlib import Path
from urllib.parse import quote

import pytest
from nexus_endpoint_core.engine import EngineStats
from nexus_endpoint_core.incident import BuilderStats
from nexus_endpoint_core.publisher import PublishResult
from nexus_endpoint_core.store import ExportReport, StoreStats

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
    assert report["evidence_set"] == "COMPLETE"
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
    assert (report["evidence_set"], report["problems"]) == (
        "INCOMPLETE",
        ["COMBINE_FILE_MISSING"],
    )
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
        "pending_versions_at_end": 0,
        "counters": {
            "engine": zeros(EngineStats) | {"events_received": 40, "rules_enabled": 3},
            "builder": zeros(BuilderStats) | {"versions_frozen": 3},
            "harness": {name: 0 for name in harness.HARNESS_COUNTERS}
            | {"input_lines": 40},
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
}


@pytest.mark.parametrize("apply,reason", CONDITIONS.values(), ids=CONDITIONS)
def test_each_condition_alone_makes_the_evidence_set_incomplete(apply, reason):
    verdict = harness.judge(apply(complete_facts()))
    assert verdict["evidence_set"] == "INCOMPLETE"
    assert reason in verdict["reasons"]
    # The evidence condition is not a detection loss.
    assert verdict["detection_loss"] is False


def test_interrupted_never_ends_complete_even_when_every_other_check_passes():
    facts = complete_facts() | {"interrupted": True}
    assert harness.judge(facts)["reasons"] == ["INTERRUPTED"]


def test_a_refused_version_that_was_persisted_later_can_still_be_complete():
    facts = complete_facts()
    facts["counters"]["publish"]["refused"] = 2
    facts["counters"]["store"]["store_refused"] = 2
    assert harness.judge(facts)["evidence_set"] == "COMPLETE"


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
        ("harness", "events_refused"),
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
