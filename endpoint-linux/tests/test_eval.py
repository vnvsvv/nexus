import importlib.util
import json
import os
import subprocess
import sys
from copy import deepcopy
from datetime import datetime
from pathlib import Path

import pytest
from nexus_eval.__main__ import main

ROOT = Path(__file__).resolve().parents[2]
INCIDENT = ROOT / "contracts/fixtures/incident_linux_l1.json"
MANIFEST = Path(__file__).parent / "data/eval/l1-synthetic-manifest.json"


@pytest.fixture
def incident():
    return json.loads(INCIDENT.read_text())


@pytest.fixture
def manifest():
    return json.loads(MANIFEST.read_text())


def run(tmp_path, incidents, manifests, expected_exit=0):
    inc = tmp_path / "incidents.json"
    inc.write_text(incidents if isinstance(incidents, str) else json.dumps(incidents))
    if isinstance(manifests, list):
        directory = tmp_path / "manifests"
        directory.mkdir()
        for index, item in enumerate(manifests):
            (directory / f"{index}.json").write_text(json.dumps(item))
        manifests = directory
    elif isinstance(manifests, dict):
        item = manifests
        manifests = tmp_path / "manifest.json"
        manifests.write_text(json.dumps(item))
    md, data = tmp_path / "report.md", tmp_path / "report.json"
    args = [
        "compare",
        "--incidents",
        str(inc),
        "--manifests",
        str(manifests),
        "--out",
        str(md),
        "--json-out",
        str(data),
        "--provenance",
        "synthetic",
    ]
    assert main(args) == expected_exit
    if expected_exit:
        assert not md.exists() and not data.exists()
        return None
    report = json.loads(data.read_text())
    return report["runs"][0] if len(report["runs"]) == 1 else report


def test_complete_synthetic_fixture(tmp_path, incident, manifest):
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "EVALUATED"
    assert result["process_recall"] == {"numerator": 4, "denominator": 4, "value": 1.0}
    assert (
        result["edge_precision"]["numerator"]
        == result["edge_precision"]["denominator"]
        == 5
    )
    assert result["edge_precision"]["value"] == 1.0
    assert result["root"]["classification"] == "CORRECT"
    assert not result["evidence_integrity"]["findings"]
    assert not result["unverified_expected_relationships"]


def test_missing_process(tmp_path, incident, manifest):
    incident["process_nodes"].pop(2)
    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["value"] == 0.75
    assert result["missing_processes"] == [2]


@pytest.mark.parametrize(
    "change,index",
    [("parent", 1), ("file_path", 3), ("operation", 3), ("dst_ip", 4), ("dst_port", 4)],
)
def test_incorrect_edges(tmp_path, incident, manifest, change, index):
    if change == "parent":
        incident["relationships"][index]["from"] = incident["root_process_instance_id"]
    elif change == "file_path":
        incident["relationships"][index]["to"] = "file:/test/other"
    elif change == "operation":
        incident["evidence"][3]["event"]["file"]["operation"] = "write"
    else:
        incident["connections"][0][change] = {"dst_ip": "192.0.2.55", "dst_port": 8123}[
            change
        ]
    result = run(tmp_path, incident, manifest)
    # A wait window and path identify the designated read but cannot exclude a
    # separate write. Its binding to a read step is independently auditable.
    if change == "operation":
        assert result["relationships"][index]["classification"] == "UNVERIFIABLE"
        assert "RULE_PREDICATE_MISMATCH" in {
            f["code"] for f in result["evidence_integrity"]["findings"]
        }
    else:
        assert result["relationships"][index]["classification"] == "VERIFIED_INCORRECT"


@pytest.mark.parametrize(
    "field", ["src_port", "src_ip", "protocol", "direction", "dst_ip", "dst_port"]
)
def test_partial_network_observation(tmp_path, incident, manifest, field):
    del manifest["steps"][-1][field]
    result = run(tmp_path, incident, manifest)
    assert result["relationships"][4]["classification"] == "UNVERIFIABLE"
    assert field in result["relationships"][4]["reason"]
    assert result["edge_precision"]["value"] is None
    assert result["edge_precision"]["lower_bound"] == 0.8


def test_planned_target_is_not_observed(tmp_path, incident, manifest):
    manifest["steps"].pop()
    manifest["connection_observed"] = False
    result = run(tmp_path, incident, manifest)
    assert result["relationships"][4]["classification"] == "UNVERIFIABLE"


def test_wrong_root(tmp_path, incident, manifest):
    incident["root_process_instance_id"] = incident["process_nodes"][1][
        "process_instance_id"
    ]
    assert run(tmp_path, incident, manifest)["root"]["classification"] == "INCORRECT"


def test_duplicate_pid_ambiguous(tmp_path, incident, manifest):
    duplicate = deepcopy(incident["process_nodes"][0])
    duplicate["process_instance_id"] += "-duplicate"
    incident["process_nodes"].append(duplicate)
    result = run(tmp_path, incident, manifest)
    assert result["root"]["classification"] == "UNVERIFIABLE"
    assert result["ambiguous_processes"] == [0]


def test_reused_pid_outside_observation(tmp_path, incident, manifest):
    duplicate = deepcopy(incident["process_nodes"][2])
    duplicate.update(
        process_instance_id="linux-vm-01:old",
        start_time_utc="2026-11-15T10:29:00.000Z",
        end_time_utc="2026-11-15T10:29:01.000Z",
    )
    incident["process_nodes"].append(duplicate)
    assert run(tmp_path, incident, manifest)["process_recall"]["value"] == 1.0


def test_explicit_invoked_alias(tmp_path, incident, manifest):
    manifest["root_binary"] = manifest["steps"][0]["binary"] = "/usr/bin/python3.11"
    manifest["steps"][0]["invoked_binary"] = "/usr/bin/python3"
    assert run(tmp_path, incident, manifest)["root"]["classification"] == "CORRECT"


def test_no_basename_matching(tmp_path, incident, manifest):
    manifest["root_binary"] = manifest["steps"][0]["binary"] = "/different/python3"
    assert run(tmp_path, incident, manifest)["root"]["classification"] == "UNVERIFIABLE"


def test_wrong_run_despite_detection_time(tmp_path, incident, manifest):
    for row in [manifest, *manifest["steps"]]:
        for field in ("start_utc", "end_utc", "observed_at_utc"):
            if field in row:
                row[field] = row[field].replace("10:30", "11:30")
    incident["detected_at_utc"] = manifest["start_utc"]
    incident["updated_at_utc"] = manifest["end_utc"]
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "MISSING_INCIDENT"
    assert result["process_recall"]["numerator"] == 0


def test_multiple_runs_are_not_guessed(tmp_path, incident, manifest):
    other = deepcopy(manifest)
    other["start_utc"] = "2026-11-15T10:30:01.125Z"
    result = run(tmp_path, incident, [manifest, other])
    assert {item["status"] for item in result["runs"]} == {"AMBIGUOUS_INCIDENT"}


def test_missing_incident(tmp_path, manifest):
    result = run(tmp_path, [], manifest)
    assert result["root"]["classification"] == "MISSING_INCIDENT"
    assert result["missing_processes"] == [0, 1, 2, 4]
    assert result["edge_precision"]["value"] is None


def test_multiple_incidents_are_not_ranked(tmp_path, incident, manifest):
    other = deepcopy(incident)
    other["incident_id"] += "-second"
    result = run(tmp_path, [other, incident], manifest)
    assert result["status"] == "AMBIGUOUS_INCIDENT"
    assert result["process_recall"]["value"] is None


def test_scores_highest_version(tmp_path, incident, manifest):
    newer = deepcopy(incident)
    newer["incident_version"] = 2
    newer["root_process_instance_id"] = newer["process_nodes"][1]["process_instance_id"]
    result = run(tmp_path, [newer, incident, incident], manifest)
    assert result["incident"]["version"] == 2
    assert result["root"]["classification"] == "INCORRECT"


@pytest.mark.parametrize(
    "change,code",
    [
        ("unknown", "UNKNOWN_EVIDENCE_ID"),
        ("duplicate", "DUPLICATE_EVIDENCE_ID"),
        ("contradictory", "CONTRADICTORY_EVIDENCE_ID"),
        ("nested", "EVIDENCE_ID_MISMATCH"),
        ("irrelevant", "IRRELEVANT_RELATIONSHIP_EVIDENCE"),
        ("empty", "MISSING_EVIDENCE_REFERENCES"),
        ("fallback", "MISSING_UNCERTAINTY_GAP"),
        ("placeholder", "OVERSTATED_CONFIDENCE"),
        ("connection", "IRRELEVANT_CONNECTION_EVIDENCE"),
        ("binding", "INVALID_RULE_BINDING_ROLE"),
    ],
)
def test_evidence_integrity(tmp_path, incident, manifest, change, code):
    edge = incident["relationships"][3]
    if change == "unknown":
        edge["evidence_event_ids"] = ["unknown"]
    elif change in {"duplicate", "contradictory"}:
        record = deepcopy(incident["evidence"][3])
        if change == "duplicate":
            record["role"] = "context"  # Same payload, conflicting binding role.
        if change == "contradictory":
            record["event"]["file"]["operation"] = "write"
        incident["evidence"].append(record)
    elif change == "nested":
        incident["evidence"][3]["event"]["event_id"] = "linux-vm-01:evt-00000000ffff"
    elif change == "irrelevant":
        edge["evidence_event_ids"] = [incident["evidence"][0]["event_id"]]
    elif change == "empty":
        edge["evidence_event_ids"] = []
    elif change == "fallback":
        incident["evidence"][3]["event"]["attributes"][
            "identity_resolution"
        ] = "pid_start_time"
        incident["gaps"] = [
            {"code": "IDENTITY_INFERRED", "message": "unrelated", "related": ["wrong"]}
        ]
    elif change == "placeholder":
        incident["process_nodes"][2]["placeholder"] = True
    elif change == "connection":
        incident["connections"][0]["src_port"] += 1
    elif change == "binding":
        incident["rule_matches"][0]["bindings"]["read"] = incident["evidence"][2][
            "event_id"
        ]
    result = run(tmp_path, incident, manifest)
    assert code in {
        finding["code"] for finding in result["evidence_integrity"]["findings"]
    }


def test_inferred_relationship_with_relevant_gap(tmp_path, incident, manifest):
    incident["relationships"][3]["basis"] = "inferred"
    event = incident["evidence"][3]["event"]
    event["attributes"]["identity_resolution"] = "pid_start_time"
    incident["confidence"] = "medium"
    incident["gaps"] = [
        {
            "code": "IDENTITY_INFERRED",
            "message": "fallback",
            "related": [event["event_id"]],
        }
    ]
    result = run(tmp_path, incident, manifest)
    assert result["edge_precision"]["value"] == 1.0
    assert not result["evidence_integrity"]["findings"]


@pytest.mark.parametrize(
    "change",
    [
        "bad_json",
        "duplicate_key",
        "incident",
        "same_version",
        "missing_key",
        "bad_time",
        "bad_incident_time",
        "empty_dir",
        "duplicate_step",
        "contradictory_root",
        "invalid_pid",
        "duplicate_run",
        "no_process_for_file",
    ],
)
def test_invalid_input_never_produces_reports(
    tmp_path, incident, manifest, capsys, change
):
    if change == "bad_json":
        incident = '{"secret payload":'
    elif change == "duplicate_key":
        # With last-key-wins parsing this would be a valid canonical incident.
        incident = '{"endpoint_id": "duplicate", ' + json.dumps(incident)[1:]
    elif change == "incident":
        incident["evidence"][3]["event"].pop("file")
    elif change == "same_version":
        other = deepcopy(incident)
        other["confidence"] = "medium"
        incident = [incident, other]
    elif change == "missing_key":
        manifest.pop("target")
    elif change == "bad_time":
        manifest["end_utc"] = "2026-02-30T10:30:07.100Z"
    elif change == "bad_incident_time":
        incident["detected_at_utc"] = "2026-02-30T10:30:07.100Z"
    elif change == "empty_dir":
        manifest = []
    elif change == "duplicate_step":
        manifest["steps"].append(deepcopy(manifest["steps"][2]))
    elif change == "contradictory_root":
        manifest["root_binary"] = "/wrong/python3"
    elif change == "invalid_pid":
        manifest["steps"][2]["pid"] = True
    elif change == "duplicate_run":
        manifest = [manifest, manifest]
    elif change == "no_process_for_file":
        manifest["steps"][3]["pid"] = 900
    run(tmp_path, incident, manifest, expected_exit=2)
    error = capsys.readouterr().err
    assert error and "secret payload" not in error and str(tmp_path) not in error


def test_empty_denominator(tmp_path, manifest):
    manifest.update(steps=[], connection_observed=False)
    result = run(tmp_path, [], manifest)
    assert result["process_recall"] == {"numerator": 0, "denominator": 0, "value": None}
    assert result["edge_precision"]["lower_bound"] is None


def test_current_writer_shape_does_not_verify_historical_file(
    tmp_path, incident, manifest
):
    spec = importlib.util.spec_from_file_location(
        "l1_manifest_writer", ROOT / "lab/scenarios/l1_stage_and_send.py"
    )
    assert spec is not None and spec.loader is not None
    writer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(writer)

    def clock(value: str) -> str:
        return f"{datetime.fromisoformat(value).timestamp():.6f}"

    reader, client = manifest["steps"][2], manifest["steps"][4]
    trace = (
        f"reader\t{reader['pid']}\t{clock(reader['start_utc'])}\t{clock(reader['end_utc'])}\t0\n"
        "socket\t\t0\t192.168.20.10\t8443\t200\n"
        f"client\t{client['pid']}\t{clock(client['start_utc'])}\t{clock(client['end_utc'])}\t0\n"
    )
    manifest["steps"][2:] = writer.child_steps(trace, manifest["steps"][1]["pid"])
    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["value"] == 1.0
    # The historical path and the current writer refer to different accesses.
    assert result["relationships"][3]["classification"] == "UNVERIFIABLE"
    assert result["relationships"][4]["classification"] == "UNVERIFIABLE"


def test_report_cli_is_deterministic(tmp_path):
    outputs = []
    for suffix in ("first", "second"):
        md, data = tmp_path / f"{suffix}.md", tmp_path / f"{suffix}.json"
        subprocess.run(
            [
                sys.executable,
                "-m",
                "nexus_eval",
                "compare",
                "--incidents",
                str(INCIDENT),
                "--manifests",
                str(MANIFEST),
                "--out",
                str(md),
                "--json-out",
                str(data),
                "--provenance",
                "synthetic",
            ],
            env=os.environ
            | {
                "PYTHONPATH": os.pathsep.join(
                    (str(ROOT / "endpoint-linux"), os.environ.get("PYTHONPATH", ""))
                )
            },
            cwd=ROOT,
            check=True,
        )
        outputs.append((md.read_bytes(), data.read_bytes()))
    assert outputs[0] == outputs[1]
    assert b"Synthetic" in outputs[0][0] and b"100.0%" in outputs[0][0]
    assert str(ROOT).encode() not in outputs[0][1]


def test_stale_open_lifetime_does_not_verify_root(tmp_path, incident, manifest):
    node = incident["process_nodes"][0]
    event = incident["evidence"][0]["event"]
    old = "2026-11-15T09:00:00.000Z"
    node["start_time_utc"] = event["process_start_time_utc"] = event[
        "timestamp_utc"
    ] = old
    result = run(tmp_path, incident, manifest)
    assert result["root"]["classification"] == "UNVERIFIABLE"
    assert result["unverifiable_processes"] == [0]


def test_parent_ppid_can_disambiguate_without_using_reported_edges(
    tmp_path, incident, manifest
):
    node = deepcopy(incident["process_nodes"][2])
    node["process_instance_id"] += "-rival"
    event = deepcopy(incident["evidence"][2])
    event["event_id"] = event["event"]["event_id"] = "linux-vm-01:evt-00000000abcd"
    event["event"]["process_instance_id"] = node["process_instance_id"]
    event["event"]["ppid"] = 999
    incident["process_nodes"].append(node)
    incident["evidence"].append(event)
    assert run(tmp_path, incident, manifest)["process_recall"]["value"] == 1.0


def test_same_pid_can_be_matched_twice_with_distinct_incarnations(
    tmp_path, incident, manifest
):
    later = deepcopy(manifest["steps"][2])
    later.update(
        start_utc="2026-11-15T10:30:06.100Z", end_utc="2026-11-15T10:30:06.500Z"
    )
    manifest["steps"].append(later)
    duplicate = deepcopy(incident["process_nodes"][2])
    duplicate.update(
        process_instance_id="linux-vm-01:new-cat",
        start_time_utc=later["start_utc"],
        end_time_utc=later["end_utc"],
    )
    incident["process_nodes"].append(duplicate)
    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["value"] == 1.0
    assert (
        result["processes"][2]["process_instance_id"]
        != result["processes"][-1]["process_instance_id"]
    )


def test_node_with_undated_start_cannot_count_twice(tmp_path, incident, manifest):
    later = deepcopy(manifest["steps"][2])
    later.update(
        start_utc="2026-11-15T10:30:06.100Z", end_utc="2026-11-15T10:30:06.500Z"
    )
    manifest["steps"].append(later)
    node = incident["process_nodes"][2]
    node.pop("start_time_utc")
    node.pop("end_time_utc")
    incident["evidence"] = [
        r
        for r in incident["evidence"]
        if r["event"]["process_instance_id"] != node["process_instance_id"]
    ]
    result = run(tmp_path, incident, manifest)
    assert result["ambiguous_processes"] == [2, 6]


@pytest.mark.parametrize("edge,steps", [(0, [0, 1]), (1, [1, 2])])
def test_unreported_edge_does_not_change_reported_edge_precision(
    tmp_path, incident, manifest, edge, steps
):
    incident["relationships"].pop(edge)
    result = run(tmp_path, incident, manifest)
    assert result["edge_precision"]["value"] == 1.0
    assert result["unverified_expected_relationships"] == [
        {
            "type": "PARENT_OF",
            "manifest_steps": steps,
            "classification": "NO_CORRESPONDING_REPORTED_EDGE",
        }
    ]


def test_all_unverifiable_edges_have_no_lower_bound(tmp_path, incident, manifest):
    incident["relationships"] = incident["relationships"][4:]
    manifest["steps"][-1].pop("src_port")
    result = run(tmp_path, incident, manifest)
    assert (
        result["edge_precision"]["value"]
        is result["edge_precision"]["lower_bound"]
        is None
    )


def test_external_parent_without_native_id_requires_gap(tmp_path, incident, manifest):
    incident["process_nodes"][0].pop("parent_process_instance_id")
    incident["evidence"][0]["event"].pop("parent_process_instance_id")
    findings = run(tmp_path, incident, manifest)["evidence_integrity"]["findings"]
    assert {(item["code"], item["location"]) for item in findings} == {
        ("MISSING_UNCERTAINTY_GAP", "process_nodes/0"),
    }


def test_dns_relationship_is_audited_outside_precision(tmp_path, incident, manifest):
    incident["relationships"].append(
        {
            "type": "RESOLVED",
            "from": incident["root_process_instance_id"],
            "to": "dns:test.invalid",
            "basis": "observed",
            "evidence_event_ids": [incident["evidence"][0]["event_id"]],
        }
    )
    result = run(tmp_path, incident, manifest)
    assert result["edge_precision"]["denominator"] == 5
    assert result["evidence_integrity"]["relationships_audited"] == 6
    assert any(
        f["location"] == "relationships/5"
        for f in result["evidence_integrity"]["findings"]
    )


def test_no_output_overwrites_input_or_other_format(tmp_path):
    before = MANIFEST.read_bytes()
    args = [
        "compare",
        "--incidents",
        str(INCIDENT),
        "--manifests",
        str(MANIFEST),
        "--out",
        str(MANIFEST),
        "--json-out",
        str(tmp_path / "report.json"),
    ]
    assert main(args) == 2
    assert MANIFEST.read_bytes() == before
    assert not (tmp_path / "report.json").exists()


def test_unwritable_report_destination_is_an_operational_failure(tmp_path):
    md = tmp_path / "report.md"
    md.write_text("existing report")
    args = [
        "compare",
        "--incidents",
        str(INCIDENT),
        "--manifests",
        str(MANIFEST),
        "--out",
        str(md),
        "--json-out",
        str(tmp_path / "missing-dir" / "report.json"),
    ]
    assert main(args) == 3
    assert md.read_text() == "existing report"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["report.md"]


def test_socket_claim_with_unknown_port_stays_unknown(tmp_path, incident, manifest):
    incident["connections"][0]["src_port"] = 0
    result = run(tmp_path, incident, manifest)
    assert result["relationships"][4]["classification"] == "UNVERIFIABLE"
    codes = {finding["code"] for finding in result["evidence_integrity"]["findings"]}
    assert {
        "IRRELEVANT_CONNECTION_EVIDENCE",
        "MISSING_SUPPORTED_HOST_CONNECTION",
    } <= codes


def test_network_event_can_be_compared_when_host_connection_is_missing(
    tmp_path, incident, manifest
):
    incident["connections"].clear()
    result = run(tmp_path, incident, manifest)
    assert result["relationships"][4]["classification"] == "VERIFIED_CORRECT"
    assert [f["code"] for f in result["evidence_integrity"]["findings"]] == [
        "MISSING_SUPPORTED_HOST_CONNECTION",
    ]


def test_version_chain_that_changes_runs_is_ambiguous(tmp_path, incident, manifest):
    newer = deepcopy(incident)
    newer["incident_version"] = 2
    for node in newer["process_nodes"]:
        for field in ("start_time_utc", "end_time_utc"):
            if field in node:
                node[field] = node[field].replace("10:30", "11:30")
    for item in newer["evidence"]:
        for field in ("timestamp_utc", "process_start_time_utc"):
            if field in item["event"]:
                item["event"][field] = item["event"][field].replace("10:30", "11:30")
    for match in newer["rule_matches"]:
        match["matched_at_utc"] = match["matched_at_utc"].replace("10:30", "11:30")
    other = deepcopy(manifest)
    for row in [other, *other["steps"]]:
        for field in ("start_utc", "end_utc", "observed_at_utc"):
            if field in row:
                row[field] = row[field].replace("10:30", "11:30")
    result = run(tmp_path, [newer, incident], [manifest, other])
    assert [row["status"] for row in result["runs"]] == ["AMBIGUOUS_INCIDENT"] * 2
    assert len(result["other_incident_audits"]) == 2


@pytest.mark.parametrize(
    "case",
    [
        "context",
        "ppid",
        "scope",
        "duplicate",
        "extra",
        "binding",
        "annotation",
        "coverage",
        "partial",
    ],
)
def test_audit_regression(case, tmp_path, incident, manifest):
    nodes, events, edges = (
        incident[k] for k in ("process_nodes", "evidence", "relationships")
    )
    if case == "context":
        context = nodes[1].copy()
        for node in nodes:
            node["pid"] += 10000
        for item in events:
            item["event"]["pid"] += 10000
            item["event"]["ppid"] += 10000
        nodes.append(
            context | {"role": "context", "process_instance_id": "linux-vm-01:context"}
        )
    elif case == "ppid":
        events[0]["event"]["ppid"] = 9999
    elif case == "scope":
        for node in nodes:
            node["process_instance_id"] = "foreign:" + node["process_instance_id"]
    elif case == "duplicate":
        edges[3]["to"] = "file:/wrong"
        edges.extend([edges[0]] * 20)
    elif case == "extra":
        item = deepcopy(events[3])
        item["event_id"] = item["event"]["event_id"] = "linux-vm-01:evt-000000000abc"
        item["role"] = "context"
        item["event"]["file"]["path"] = "/other"
        events.append(item)
        edges.append(
            edges[3] | {"to": "file:/other", "evidence_event_ids": [item["event_id"]]}
        )
    elif case == "binding":
        b = incident["rule_matches"][0]["bindings"]
        b["net"], b["read"] = b["read"], b["net"]
    elif case == "annotation":
        events[3]["event"]["attributes"]["identity_resolution"] = {}
    elif case == "coverage":
        del edges[1:]
    else:
        del nodes[2:]
    r = run(tmp_path, incident, manifest)
    if case == "context":
        assert r["association"] == "UNASSOCIATED"
    elif case == "ppid":
        assert r["root"]["classification"] == "CORRECT"
        assert r["process_recall"]["numerator"] == 4
        assert r["processes"][0]["parent_pid_conflict"]
    elif case == "scope":
        assert r["process_recall"]["numerator"] == 0
    elif case == "duplicate":
        assert r["edge_precision"]["value"] == 0.8
    elif case == "extra":
        assert r["relationships"][-1]["classification"] == "UNVERIFIABLE"
    elif case in ("binding", "annotation"):
        code = (
            "RULE_STEP_TYPE_MISMATCH"
            if case == "binding"
            else "UNSUPPORTED_IDENTITY_RESOLUTION"
        )
        assert code in {f["code"] for f in r["evidence_integrity"]["findings"]}
    elif case == "coverage":
        assert r["expected_edge_coverage"]["value"] == 0.2
    else:
        assert r["process_recall"]["value"] == 0.5


def test_declared_provenance_and_supported_coverage(tmp_path, incident, manifest):
    incident["relationships"][0]["evidence_event_ids"] = []
    r = run(tmp_path, incident, manifest)
    assert r["expected_edge_coverage"]["value"] == 1.0
    assert r["verified_correct_with_passing_edge_audit"] == 4
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["provenance"] == {
        "caller_declared": "synthetic",
        "acquisition_verified": False,
    }


def test_replayed_provenance_is_declared_and_never_verified(
    tmp_path, incident, manifest
):
    """`replayed`: an offline replay of a recorded lab capture, not a live agent run."""
    run(tmp_path, incident, manifest)  # writes incidents.json and manifest.json
    md, data = tmp_path / "replayed.md", tmp_path / "replayed.json"
    args = ["compare", "--incidents", str(tmp_path / "incidents.json")]
    args += ["--manifests", str(tmp_path / "manifest.json"), "--out", str(md)]
    args += ["--json-out", str(data), "--provenance", "replayed"]
    assert main(args) == 0
    report = json.loads(data.read_text())
    assert report["provenance"] == {
        "caller_declared": "replayed",
        "acquisition_verified": False,
    }
    assert (
        "Caller-declared offline replay of a recorded lab capture. Not a live agent run."
        " Acquisition provenance is unverified."
    ) in md.read_text()


def test_measured_provenance_is_kept_for_incidents_a_running_agent_produced():
    from nexus_eval.report import PROVENANCE

    assert set(PROVENANCE) == {"synthetic", "measured", "replayed", "unspecified"}
    assert PROVENANCE["measured"] != PROVENANCE["replayed"]


def test_unknown_rule_version_is_disclosed(tmp_path, incident, manifest):
    incident["rule_matches"][0]["rule_version"] = "unavailable"
    run(tmp_path, incident, manifest)
    report = json.loads((tmp_path / "report.json").read_text())
    audit = report["other_incident_audits"][0]["evidence_integrity"]
    assert "RULE_STEP_UNVERIFIABLE" in {f["code"] for f in audit["findings"]}


def test_extra_socket_is_outside_ground_truth(tmp_path, incident, manifest):
    item = deepcopy(incident["evidence"][-1])
    identity = "linux-vm-01:evt-000000000abc"
    item["event_id"] = item["event"]["event_id"] = identity
    item["event"]["network"]["dst_port"] = 9000
    item["role"] = "context"
    incident["evidence"].append(item)
    incident["relationships"].append(
        incident["relationships"][-1]
        | {"to": "net:192.168.20.10:9000/TCP", "evidence_event_ids": [identity]}
    )
    r = run(tmp_path, incident, manifest)
    assert r["relationships"][-1]["classification"] == "UNVERIFIABLE"


def test_unlinked_starts_do_not_associate(tmp_path, incident, manifest):
    bindings = incident["rule_matches"][0]["bindings"]
    for step in ("net", "read"):
        del bindings[step]
    for item in incident["evidence"]:
        item["event"].pop("ppid", None)
        item["event"].pop("parent_process_instance_id", None)
    assert run(tmp_path, incident, manifest)["association"] == "UNASSOCIATED"


def test_conflicting_start_binary_withholds_root(tmp_path, incident, manifest):
    incident["evidence"][0]["event"]["binary"] = "/foreign"
    result = run(tmp_path, incident, manifest)
    assert result["root"]["classification"] == "UNVERIFIABLE"
    assert result["process_recall"]["numerator"] == 3


def test_unknown_rule_without_bindings_is_unverifiable(tmp_path, incident, manifest):
    incident["rule_matches"][0].update(rule_version="unavailable", bindings={})
    run(tmp_path, incident, manifest)
    report = json.loads((tmp_path / "report.json").read_text())
    findings = report["other_incident_audits"][0]["evidence_integrity"]["findings"]
    assert "RULE_STEP_UNVERIFIABLE" in {finding["code"] for finding in findings}


def test_missing_binding_is_reported(tmp_path, incident, manifest):
    del incident["rule_matches"][0]["bindings"]["read"]
    result = run(tmp_path, incident, manifest)
    assert "MISSING_RULE_BINDING" in {
        finding["code"] for finding in result["evidence_integrity"]["findings"]
    }


def test_equivalent_network_target_cannot_inflate_precision(
    tmp_path, incident, manifest
):
    edges = incident["relationships"]
    edges[3]["to"] = "file:/wrong"
    edges.append(edges[-1] | {"to": edges[-1]["to"].replace(":8443/", ":08443/")})
    result = run(tmp_path, incident, manifest)
    assert result["edge_precision"]["value"] == 0.8
    assert result["duplicate_relationship_indices"] == [5]


def test_uncertain_association_without_node_clocks(tmp_path, incident, manifest):
    incident["evidence"].clear()
    for node in incident["process_nodes"]:
        node.pop("start_time_utc", None)
    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["value"] is None
    assert result["root"]["classification"] == "UNVERIFIABLE"


def test_internal_parent_identity_conflict_withholds_credit(
    tmp_path, incident, manifest
):
    incident["process_nodes"][0]["parent_process_instance_id"] = "linux-vm-01:other"
    result = run(tmp_path, incident, manifest)
    assert result["root"]["classification"] == "UNVERIFIABLE"


def test_empty_export_has_no_measured_recall_or_coverage(tmp_path, manifest):
    result = run(tmp_path, [], manifest)
    assert result["association"] == "UNASSOCIATED"
    assert result["process_recall"]["value"] is None
    assert result["expected_edge_coverage"]["value"] is None
    assert result["expected_edge_coverage"]["denominator"] == 5


@pytest.mark.parametrize(
    "case",
    ["starts", "duplicate_conflict", "parents", "late_start", "replay", "upgrade"],
)
def test_native_start_consistency(tmp_path, incident, manifest, case):
    events = incident["evidence"]
    node = incident["process_nodes"][0]
    extra = deepcopy(events[0])
    if case != "duplicate_conflict" and case != "replay":
        extra["event_id"] = extra["event"]["event_id"] = "linux-vm-01:evt-000000000abc"
    if case in ("starts", "late_start"):
        node.pop("start_time_utc")
        extra["event"]["timestamp_utc"] = extra["event"]["process_start_time_utc"] = (
            "2026-11-15T10:30:03.000Z"
        )
    if case == "late_start":
        events.pop(0)
    if case in ("parents", "duplicate_conflict"):
        extra["event"]["ppid"] = 5555
    if case == "upgrade":
        extra["event"]["attributes"]["identity_resolution"] = "placeholder"
        extra["event"]["timestamp_utc"] = "2026-11-15T10:30:01.110Z"
        extra["event"].pop("process_start_time_utc")
        events.insert(0, extra)
    else:
        events.append(extra)
    result = run(tmp_path, incident, manifest)
    if case in ("replay", "upgrade"):
        assert result["process_recall"]["numerator"] == 4
        assert result["root"]["classification"] == "CORRECT"
        assert result["verified_correct_with_passing_edge_audit"] == 5
    else:
        assert result["process_recall"]["numerator"] == 3
        assert result["root"]["classification"] == "UNVERIFIABLE"
        assert result["verified_correct_with_passing_edge_audit"] < 5
        if case != "late_start":
            assert 0 not in result["evidence_integrity"]["passed_relationship_indices"]


@pytest.mark.parametrize("partial", [True, False])
def test_native_parent_anchors(tmp_path, incident, manifest, partial):
    for item in incident["evidence"]:
        item["event"].pop("ppid", None)
    if partial:
        del incident["process_nodes"][3:]
        del incident["relationships"][2:]
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "EVALUATED"
    assert result["root"]["classification"] == "CORRECT"


def test_duplicate_wrong_socket_target(tmp_path, incident, manifest):
    edges = incident["relationships"]
    edges[-1]["to"] = "net:192.168.20.10:1111/TCP"
    edges.append(edges[-1] | {"to": "net:192.168.20.10:01111/TCP"})
    assert run(tmp_path, incident, manifest)["edge_precision"]["value"] == 0.8


def test_read_binding_cannot_identify_extra_write(tmp_path, incident, manifest):
    read = incident["evidence"][3]
    write = deepcopy(read)
    write["event_id"] = write["event"]["event_id"] = "linux-vm-01:evt-000000000abc"
    write["event"]["timestamp_utc"] = "2026-11-15T10:30:02.051Z"
    write["event"]["file"]["operation"] = "write"
    incident["evidence"].append(write)
    incident["relationships"].append(
        incident["relationships"][3] | {"evidence_event_ids": [write["event_id"]]}
    )
    for item in (read, write):
        incident["rule_matches"][0]["bindings"]["read"] = item["event_id"]
        result = run(tmp_path, incident, manifest)
        assert result["relationships"][-1]["classification"] == "UNVERIFIABLE"


def test_binding_predicates(tmp_path, incident, manifest):
    b = incident["rule_matches"][0]["bindings"]
    b["interp"], b["shell"] = b["shell"], b["interp"]
    audit = run(tmp_path, incident, manifest)["evidence_integrity"]
    assert "RULE_PREDICATE_MISMATCH" in {f["code"] for f in audit["findings"]}


@pytest.mark.parametrize("broken,code", [(False, 3), (True, 2)])
def test_unavailable_rule_metadata(
    tmp_path, incident, manifest, monkeypatch, capsys, broken, code
):
    from nexus_eval import evidence

    directory = tmp_path / "rules"
    if broken:
        directory.mkdir()
        (directory / "NX-LIN-001.yaml").write_text("[invalid")
    monkeypatch.setattr(evidence, "RULE_DIRECTORY", directory)
    run(tmp_path, incident, manifest, expected_exit=code)
    assert (
        "RULE_METADATA_INVALID" if broken else "RULE_METADATA_UNAVAILABLE"
    ) in capsys.readouterr().err


@pytest.mark.parametrize("case", ["wait", "exit", "open"])
def test_wait_and_exit_bounds(tmp_path, incident, manifest, case):
    node = incident["process_nodes"][2]
    if case == "open":
        node.pop("end_time_utc")
    else:
        node["end_time_utc"] = "2026-11-15T11:00:00.000Z"
        if case == "wait":
            incident["evidence"].pop(4)
    assert run(tmp_path, incident, manifest)["process_recall"]["numerator"] == (
        4 if case == "open" else 3
    )


def test_future_bindings_cannot_anchor(tmp_path, incident, manifest):
    incident["rule_matches"][0]["matched_at_utc"] = "2026-11-15T09:00:00.000Z"
    assert run(tmp_path, incident, manifest)["association"] == "UNASSOCIATED"


def test_separate_socket_occurrences(tmp_path, incident, manifest):
    observed = manifest["steps"][-1]
    second = observed | {"start_utc": "2026-11-15T10:30:06.500Z"}
    observed["end_utc"] = "2026-11-15T10:30:06.100Z"
    manifest["steps"].append(second)
    event = deepcopy(incident["evidence"][-1])
    event["event_id"] = event["event"]["event_id"] = "linux-vm-01:evt-000000000abc"
    event["event"]["timestamp_utc"] = second["start_utc"]
    event["role"] = "context"
    incident["evidence"].append(event)
    incident["relationships"].append(
        incident["relationships"][-1] | {"evidence_event_ids": [event["event_id"]]}
    )
    r = run(tmp_path, incident, manifest)
    assert (
        r["edge_precision"]["numerator"]
        == r["expected_edge_coverage"]["denominator"]
        == 6
    )


def test_native_activity_after_exit_disputes_lifetime(tmp_path, incident, manifest):
    incident["evidence"][3]["event"]["timestamp_utc"] = "2026-11-15T10:30:02.061Z"
    r = run(tmp_path, incident, manifest)
    assert r["process_recall"]["numerator"] == 3


def test_replay_is_disclosed_without_failing_audit(tmp_path, incident, manifest):
    item = incident["evidence"][0]
    incident["gaps"].append(
        {
            "code": "PARENT_NOT_OBSERVED",
            "message": "Root parent outside incident.",
            "related": [incident["root_process_instance_id"]],
        }
    )
    incident["evidence"].append(deepcopy(item))
    audit = run(tmp_path, incident, manifest)["evidence_integrity"]
    assert audit["status"] == "PASS"
    assert audit["replayed_evidence_ids"] == [item["event_id"]]


def test_manifest_parent_conflict_through_native_link(tmp_path, incident, manifest):
    for item in incident["evidence"]:
        item["event"].pop("ppid", None)
    manifest["steps"][2]["parent_pid"] = 9000
    r = run(tmp_path, incident, manifest)
    assert r["process_recall"]["numerator"] == 4
    assert r["processes"][2]["parent_pid_conflict"]
    assert r["relationships"][1]["classification"] == "VERIFIED_INCORRECT"


def test_native_sibling_binding_anchors(tmp_path, incident, manifest):
    bindings = incident["rule_matches"][0]["bindings"]
    del bindings["interp"], bindings["shell"]
    for item in incident["evidence"]:
        item["event"].pop("ppid", None)
    assert run(tmp_path, incident, manifest)["status"] == "EVALUATED"


def test_contradictory_network_identity_cannot_disappear(tmp_path, incident, manifest):
    record = deepcopy(incident["evidence"][-1])
    record["event"]["pid"] += 100
    incident["evidence"].append(record)
    r = run(tmp_path, incident, manifest)
    assert r["process_recall"]["numerator"] == 3


def test_network_binding_predicate(tmp_path, incident, manifest):
    incident["evidence"][-1]["event"]["network"]["dst_ip"] = "127.0.0.2"
    audit = run(tmp_path, incident, manifest)["evidence_integrity"]
    assert "RULE_PREDICATE_MISMATCH" in {f["code"] for f in audit["findings"]}


@pytest.mark.parametrize(
    "case", ["contradictory", "matching", "absent", "unresolved", "ambiguous"]
)
def test_root_node_parent_against_manifest(tmp_path, incident, manifest, case):
    root = incident["process_nodes"][0]
    start = incident["evidence"][0]["event"]
    start.pop("ppid")
    start.pop("parent_process_instance_id")
    incident["confidence"] = "medium"
    incident["gaps"].append(
        {"code": "PARENT_NOT_OBSERVED", "message": "Parent missing from start event."}
    )
    if case == "absent":
        root.pop("parent_process_instance_id")
    elif case != "unresolved":
        parent = root | {
            "process_instance_id": root["parent_process_instance_id"],
            "pid": 1800 if case == "matching" else 8123,
            "role": "context",
        }
        parent.pop("parent_process_instance_id")
        incident["process_nodes"].append(parent)
        if case == "ambiguous":
            incident["process_nodes"].append(parent | {"pid": 1800})

    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["numerator"] == 4
    assert result["root"]["classification"] == "CORRECT"
    assert result["expected_edge_coverage"]["numerator"] == 5
    assert result["processes"][0].get("parent_pid_conflict", False) == (
        case == "contradictory"
    )


@pytest.mark.parametrize(
    "case,code",
    [
        ("foreign", "FOREIGN_PROCESS_NAMESPACE"),
        ("contradictory", "CONTRADICTORY_EVIDENCE_ID"),
        ("unknown", "UNKNOWN_EVIDENCE_ID"),
        ("after_exit", "CONNECTION_PROCESS_LIFETIME_CONFLICT"),
        ("extra_reference", "UNKNOWN_EVIDENCE_ID"),
    ],
)
def test_network_occurrence_requires_usable_linkage(
    tmp_path, incident, manifest, case, code
):
    item = incident["evidence"][-1]
    edge = incident["relationships"][-1]
    conn = incident["connections"][0]
    unknown = "linux-vm-01:evt-000000000abc"
    if case == "foreign":
        item["event"]["process_instance_id"] = "foreign:exec-curl01"
    elif case == "contradictory":
        copy = deepcopy(item)
        copy["event"]["network"]["dst_port"] = 9000
        incident["evidence"].append(copy)
    elif case == "unknown":
        edge["evidence_event_ids"] = conn["evidence_event_ids"] = [unknown]
    elif case == "after_exit":
        incident["process_nodes"][-1]["end_time_utc"] = "2026-11-15T10:30:06.050Z"
        conn["first_seen_utc"] = "2026-11-15T10:30:06.900Z"
        incident["evidence"].pop()
        del incident["rule_matches"][0]["bindings"]["net"]
    else:
        edge["evidence_event_ids"].append(unknown)
        conn["evidence_event_ids"].append(unknown)
    result = run(tmp_path, incident, manifest)
    valid = case == "extra_reference"
    assert result["relationships"][-1]["classification"] == (
        "VERIFIED_CORRECT" if valid else "UNVERIFIABLE"
    )
    assert result["expected_edge_coverage"]["numerator"] == (5 if valid else 4)
    assert code in {f["code"] for f in result["evidence_integrity"]["findings"]}


@pytest.mark.parametrize("case", ["unrelated_write", "wrong_path", "read", "missing"])
def test_file_path_contradiction_requires_relevant_occurrence(
    tmp_path, incident, manifest, case
):
    edge = incident["relationships"][3]
    if case == "unrelated_write":
        item = deepcopy(incident["evidence"][3])
        item["event_id"] = item["event"]["event_id"] = "linux-vm-01:evt-000000000abc"
        item["role"] = "context"
        item["event"]["timestamp_utc"] = "2026-11-15T10:30:02.050Z"
        item["event"]["file"]["operation"] = "write"
        incident["evidence"].append(item)
        edge["evidence_event_ids"] = [item["event_id"]]
    if case in ("unrelated_write", "wrong_path"):
        edge["to"] = "file:/unrecorded"
    if case == "missing":
        edge["evidence_event_ids"] = []
    result = run(tmp_path, incident, manifest)
    expected = {
        "unrelated_write": "UNVERIFIABLE",
        "wrong_path": "VERIFIED_INCORRECT",
        "read": "VERIFIED_CORRECT",
        "missing": "UNVERIFIABLE",
    }
    assert result["relationships"][3]["classification"] == expected[case]
    if case == "unrelated_write":
        assert "IRRELEVANT_RELATIONSHIP_EVIDENCE" in {
            f["code"] for f in result["evidence_integrity"]["findings"]
        }


@pytest.mark.parametrize("case", ["future", "exited", "overlap", "unknown", "reused"])
def test_parent_instance_lifetime(tmp_path, incident, manifest, case):
    root, shell, reader = incident["process_nodes"][:3]
    if case == "reused":
        parent = shell | {
            "process_instance_id": "linux-vm-01:old-shell",
            "start_time_utc": "2026-11-15T10:30:01.400Z",
            "end_time_utc": "2026-11-15T10:30:01.700Z",
            "role": "context",
        }
        old_shell = manifest["steps"][1] | {
            "start_utc": parent["start_time_utc"],
            "end_utc": parent["end_time_utc"],
        }
        manifest["steps"].append(old_shell)
        reader["parent_process_instance_id"] = parent["process_instance_id"]
        for item in incident["evidence"]:
            if item["event"]["pid"] == reader["pid"]:
                item["event"]["parent_process_instance_id"] = parent[
                    "process_instance_id"
                ]
    else:
        parent = {
            "process_instance_id": root["parent_process_instance_id"],
            "parent_process_instance_id": "linux-vm-01:external-parent",
            "pid": 1800,
            "binary": "/usr/bin/parent",
            "role": "context",
        }
        if case == "future":
            parent["start_time_utc"] = "2026-11-15T10:30:05.000Z"
        elif case == "exited":
            parent["end_time_utc"] = "2026-11-15T10:30:01.119Z"
        elif case == "overlap":
            parent["start_time_utc"] = "2026-11-15T10:30:01.000Z"
            parent["end_time_utc"] = "2026-11-15T10:30:01.120Z"
    incident["process_nodes"].append(parent)
    result = run(tmp_path, incident, manifest)
    invalid = case in ("future", "exited", "reused")
    assert result["process_recall"]["numerator"] == (
        (5 if case == "reused" else 4) - invalid
    )
    assert result["root"]["classification"] == (
        "UNVERIFIABLE" if invalid and case != "reused" else "CORRECT"
    )
    codes = {f["code"] for f in result["evidence_integrity"]["findings"]}
    assert ("PARENT_PROCESS_LIFETIME_CONFLICT" in codes) == invalid
    if invalid:
        assert (
            result["relationships"][1 if case == "reused" else 0]["classification"]
            == "UNVERIFIABLE"
        )


@pytest.mark.parametrize(
    "case",
    [
        "valid",
        "after_exit",
        "before_start",
        "time_disagreement",
        "after_wait",
        "unknown_end",
        "extra_bad_ref",
    ],
)
def test_connection_occurrence_timing(tmp_path, incident, manifest, case):
    conn = incident["connections"][0]
    if case == "before_start":
        conn["first_seen_utc"] = "2026-11-15T10:30:05.899Z"
    if case == "after_exit":
        incident["process_nodes"][-1]["end_time_utc"] = "2026-11-15T10:30:06.050Z"
        conn["first_seen_utc"] = "2026-11-15T10:30:06.900Z"
    if case == "time_disagreement":
        conn["first_seen_utc"] = "2026-11-15T10:30:06.001Z"
    if case in ("after_wait", "unknown_end"):
        manifest["steps"][4]["end_utc"] = "2026-11-15T10:30:06.050Z"
        manifest["steps"][5].pop("end_utc")
        conn["first_seen_utc"] = "2026-11-15T10:30:06.900Z"
        if case == "unknown_end":
            manifest["steps"][4].pop("wait_status")
    if case == "extra_bad_ref":
        incident["relationships"][-1]["evidence_event_ids"].append(
            "linux-vm-01:evt-000000000abc"
        )
    result = run(tmp_path, incident, manifest)
    valid = case in ("valid", "extra_bad_ref")
    assert result["relationships"][-1]["classification"] == (
        "VERIFIED_CORRECT" if valid else "UNVERIFIABLE"
    )
    if case == "after_wait":
        assert "wait" in result["relationships"][-1]["reason"]


@pytest.mark.parametrize(
    "case", ["alternative_path", "ambiguous_read", "unrelated_ref"]
)
def test_file_reference_identifies_occurrence_first(tmp_path, incident, manifest, case):
    other = manifest["steps"][3].copy()
    edge = incident["relationships"][3]
    if case == "alternative_path":
        other["path"] = "/lab/protected/other.txt"
        edge["to"] = f"file:{other['path']}"
        manifest["steps"].append(other)
    elif case == "ambiguous_read":
        other["start_utc"] = "2026-11-15T10:30:02.035Z"
        manifest["steps"].append(other)
    else:
        item = deepcopy(incident["evidence"][3])
        item["event_id"] = item["event"]["event_id"] = "linux-vm-01:evt-000000000abc"
        item["role"] = "context"
        item["event"]["file"]["path"] = "/unobserved"
        edge["evidence_event_ids"].append(item["event_id"])
        incident["evidence"].append(item)
    result = run(tmp_path, incident, manifest)
    assert (
        result["relationships"][3]["classification"]
        == {
            "alternative_path": "VERIFIED_INCORRECT",
            "ambiguous_read": "UNVERIFIABLE",
            "unrelated_ref": "VERIFIED_CORRECT",
        }[case]
    )


def test_expired_parent_instance_outside_manifest(tmp_path, incident, manifest):
    shell, reader = incident["process_nodes"][1:3]
    old_shell = shell | {
        "process_instance_id": "linux-vm-01:old-shell",
        "start_time_utc": "2026-11-15T10:30:01.400Z",
        "end_time_utc": "2026-11-15T10:30:01.700Z",
        "role": "context",
    }
    incident["process_nodes"].append(old_shell)
    reader["parent_process_instance_id"] = old_shell["process_instance_id"]
    for item in incident["evidence"]:
        if item["event"]["process_instance_id"] == reader["process_instance_id"]:
            item["event"]["parent_process_instance_id"] = old_shell[
                "process_instance_id"
            ]

    result = run(tmp_path, incident, manifest)
    assert result["root"]["classification"] == "CORRECT"
    assert result["process_recall"]["numerator"] == 3
    assert result["relationships"][1]["classification"] == "UNVERIFIABLE"
    assert result["expected_edge_coverage"]["numerator"] == 3


@pytest.mark.parametrize("exit_ms", ["05.999", "06.001"])
def test_event_only_network_against_native_exit(tmp_path, incident, manifest, exit_ms):
    incident["connections"].clear()
    event = incident["evidence"][-1]["event"]
    event["attributes"]["identity_resolution"] = "pid_start_time"
    incident["relationships"][-1]["basis"] = "inferred"
    incident["confidence"] = "medium"
    incident["gaps"].append(
        {
            "code": "IDENTITY_INFERRED",
            "message": "PID/start-time fallback for the socket event.",
            "related": [event["event_id"]],
        }
    )
    exit_item = deepcopy(incident["evidence"][-2])
    exit_item["role"] = "context"
    exit_item["event_id"] = exit_item["event"]["event_id"] = (
        "linux-vm-01:evt-000000000abc"
    )
    exit_item["event"].update(
        event_type="process_exit",
        timestamp_utc=f"2026-11-15T10:30:{exit_ms}Z",
        exit={"exit_code": 0},
    )
    incident["evidence"].append(exit_item)

    result = run(tmp_path, incident, manifest)
    earlier_exit = exit_ms == "05.999"
    assert result["process_recall"]["numerator"] == 4
    assert result["relationships"][-1]["classification"] == (
        "UNVERIFIABLE" if earlier_exit else "VERIFIED_CORRECT"
    )
    assert result["expected_edge_coverage"]["numerator"] == (4 if earlier_exit else 5)
    audit = result["evidence_integrity"]
    assert (
        "NETWORK_EVENT_PROCESS_LIFETIME_CONFLICT"
        in {f["code"] for f in audit["findings"]}
    ) == earlier_exit
    assert (4 in audit["passed_relationship_indices"]) == (not earlier_exit)


@pytest.mark.parametrize(
    "child_index,edge_index", [(1, 0), (3, 2)], ids=["M10b-bash", "M10c-curl"]
)
def test_self_consistent_wrong_parent_is_scored(
    tmp_path, incident, manifest, child_index, edge_index
):
    nodes = incident["process_nodes"]
    root = nodes[0]
    child = nodes[child_index]
    if child_index == 1:
        parent_id = root["parent_process_instance_id"]
        parent_pid = manifest["steps"][0]["parent_pid"]
    else:
        parent_id = root["process_instance_id"]
        parent_pid = root["pid"]
    child["parent_process_instance_id"] = parent_id
    for item in incident["evidence"]:
        event = item["event"]
        if event["process_instance_id"] == child["process_instance_id"]:
            event.update(parent_process_instance_id=parent_id, ppid=parent_pid)
    incident["relationships"][edge_index]["from"] = parent_id
    result = run(tmp_path, incident, manifest)

    assert result["status"] == "EVALUATED"
    assert result["process_recall"]["value"] == 1
    assert result["root"]["classification"] == "CORRECT"
    assert result["edge_precision"]["value"] == 0.8
    assert result["expected_edge_coverage"]["value"] == 0.8
    assert result["relationships"][edge_index]["classification"] == "VERIFIED_INCORRECT"
    assert result["relationships"][-1]["classification"] == "VERIFIED_CORRECT"


def test_parent_edge_rejects_different_lifetime_of_expected_pid(
    tmp_path, incident, manifest
):
    old_shell = incident["process_nodes"][1] | {
        "process_instance_id": "linux-vm-01:old-shell",
        "start_time_utc": "2026-11-15T10:30:01.400Z",
        "end_time_utc": "2026-11-15T10:30:01.700Z",
        "role": "context",
    }
    incident["process_nodes"].append(old_shell)
    manifest["steps"].append(
        manifest["steps"][1]
        | {
            "start_utc": old_shell["start_time_utc"],
            "end_utc": old_shell["end_time_utc"],
        }
    )
    incident["relationships"][1]["from"] = old_shell["process_instance_id"]
    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["value"] == 1
    edge = result["relationships"][1]
    assert edge["classification"] == "VERIFIED_INCORRECT"
    assert "different lifetime" in edge["reason"]


def test_parent_edge_citation_requires_start_and_does_not_prove_observed_basis(
    tmp_path, incident, manifest
):
    incident["relationships"][1]["evidence_event_ids"] = [
        incident["evidence"][3]["event_id"]
    ]
    result = run(tmp_path, incident, manifest)
    findings = {
        f["code"]
        for f in result["evidence_integrity"]["findings"]
        if f["location"] == "relationships/1"
    }
    assert {"IRRELEVANT_RELATIONSHIP_EVIDENCE", "OVERSTATED_EDGE_BASIS"} <= findings


def test_placeholder_node_requires_its_own_gap(tmp_path, incident, manifest):
    incident["process_nodes"][2]["placeholder"] = True
    result = run(tmp_path, incident, manifest)
    assert ("MISSING_UNCERTAINTY_GAP", "process_nodes/2") in {
        (f["code"], f["location"]) for f in result["evidence_integrity"]["findings"]
    }


@pytest.mark.parametrize("basis", ["inferred", "observed"])
def test_native_non_start_parent_citation(tmp_path, incident, manifest, basis):
    edge = incident["relationships"][1]
    edge.update(basis=basis, evidence_event_ids=[incident["evidence"][3]["event_id"]])
    incident["gaps"].append(
        {
            "code": "PARENT_NOT_OBSERVED",
            "message": "Parent link uses a file event.",
            "related": [edge["to"]],
        }
    )
    result = run(tmp_path, incident, manifest)
    audit = result["evidence_integrity"]
    codes = {f["code"] for f in audit["findings"]}
    assert (1 in audit["passed_relationship_indices"]) == (basis == "inferred")
    assert ("RULE_LINEAGE_UNVERIFIABLE" in codes) == (basis == "observed")
    assert "OVERSTATED_CONFIDENCE" in codes
    assert result["expected_edge_coverage"]["value"] == 1


@pytest.mark.parametrize("ppid", [0, -1, 9000])
def test_parent_pid_observations_ignore_nonpositive_values(
    tmp_path, incident, manifest, ppid
):
    incident["evidence"][2]["event"]["ppid"] = ppid
    result = run(tmp_path, incident, manifest)
    audit = result["evidence_integrity"]
    assert (1 in audit["passed_relationship_indices"]) == (ppid <= 0)
    assert result["process_recall"]["numerator"] == (4 if ppid <= 0 else 3)
    assert ("PROCESS_ANCESTRY_CONFLICT" in {f["code"] for f in audit["findings"]}) == (
        ppid > 0
    )
    assert any(f["code"].startswith("RULE_LINEAGE_") for f in audit["findings"]) == (
        ppid > 0
    )


@pytest.mark.parametrize("gap_present", [True, False])
def test_unknown_root_ppid_zero_needs_gap_without_confidence_cap(
    tmp_path, incident, manifest, gap_present
):
    root = incident["process_nodes"][0]
    root.pop("parent_process_instance_id")
    root_event = incident["evidence"][0]["event"]
    root_event.pop("parent_process_instance_id")
    root_event["ppid"] = 0
    if gap_present:
        incident["gaps"].append(
            {
                "code": "PARENT_NOT_OBSERVED",
                "message": "Root parent unknown.",
                "related": [root["process_instance_id"]],
            }
        )
    result = run(tmp_path, incident, manifest)
    codes = {f["code"] for f in result["evidence_integrity"]["findings"]}
    assert ("MISSING_UNCERTAINTY_GAP" in codes) != gap_present
    assert "OVERSTATED_CONFIDENCE" not in codes
    assert result["root"]["classification"] == "CORRECT"


@pytest.mark.parametrize("confidence", ["medium", "low"])
def test_missing_required_lineage_cannot_use_node_parent(
    tmp_path, incident, manifest, confidence
):
    del incident["relationships"][1]
    incident["confidence"] = confidence
    result = run(tmp_path, incident, manifest)
    codes = {f["code"] for f in result["evidence_integrity"]["findings"]}
    assert "RULE_LINEAGE_UNVERIFIABLE" in codes
    assert "RULE_LINEAGE_MISMATCH" not in codes
    assert ("OVERSTATED_CONFIDENCE" in codes) == (confidence == "medium")
    assert result["expected_edge_coverage"]["value"] == 0.8


def test_exact_parent_conflict_remains_with_unknown_ppid(tmp_path, incident, manifest):
    event = incident["evidence"][3]["event"]
    event["parent_process_instance_id"] = incident["root_process_instance_id"]
    event["ppid"] = 0
    result = run(tmp_path, incident, manifest)
    codes = {f["code"] for f in result["evidence_integrity"]["findings"]}
    assert {
        "PROCESS_ANCESTRY_CONFLICT",
        "RULE_LINEAGE_MISMATCH",
        "OVERSTATED_CONFIDENCE",
    } <= codes


def test_ppid_alone_does_not_back_exact_inferred_parent(tmp_path, incident, manifest):
    edge = incident["relationships"][1]
    edge["basis"] = "inferred"
    incident["evidence"][2]["event"].pop("parent_process_instance_id")
    result = run(tmp_path, incident, manifest)
    findings = result["evidence_integrity"]["findings"]
    assert any(
        f["code"] == "IRRELEVANT_RELATIONSHIP_EVIDENCE"
        and f["location"] == "relationships/1"
        for f in findings
    )
    assert any(f["code"] == "RULE_LINEAGE_UNVERIFIABLE" for f in findings)


@pytest.mark.parametrize(
    "relation,of,depth,include_self,expected",
    [
        ("same", "shell", None, False, "RULE_LINEAGE_MISMATCH"),
        ("same", "read", None, False, None),
        ("child_of", "shell", None, False, None),
        ("child_of", "interp", None, False, "RULE_LINEAGE_MISMATCH"),
        ("descendant_of", "interp", 1, False, "RULE_LINEAGE_MISMATCH"),
        ("descendant_of", "interp", 2, False, None),
        ("descendant_of", "read", 2, True, None),
        ("descendant_of", "read", 2, False, "RULE_LINEAGE_MISMATCH"),
    ],
)
def test_lineage_rule_variants(
    tmp_path,
    incident,
    manifest,
    monkeypatch,
    relation,
    of,
    depth,
    include_self,
    expected,
):
    from nexus_endpoint_core.rules import Lineage
    from nexus_eval import evidence

    steps = evidence.rule_steps().copy()
    key = ("NX-LIN-001", "1.0")
    steps[key] = steps[key].copy()
    extra = {"max_depth": depth, "include_self": include_self} if depth else {}
    lineage = Lineage(relation=relation, of=of, **extra)
    steps[key]["read"] = steps[key]["read"].model_copy(update={"lineage": lineage})
    monkeypatch.setattr(evidence, "rule_steps", lambda: steps)
    result = run(tmp_path, incident, manifest)
    ref = incident["rule_matches"][0]["bindings"]["read"]
    found = [
        f["code"]
        for f in result["evidence_integrity"]["findings"]
        if f["code"].startswith("RULE_LINEAGE_") and f.get("reference") == ref
    ]
    assert found == ([expected] if expected else [])
    if relation == "same":
        assert not any(
            f["code"] == "OVERSTATED_CONFIDENCE"
            for f in result["evidence_integrity"]["findings"]
        )


@pytest.mark.parametrize("doubt", ["placeholder", "fallback"])
def test_identity_doubt_outside_matched_path_caps_confidence(
    tmp_path, incident, manifest, doubt
):
    root = incident["process_nodes"][0]
    parent = root | {
        "process_instance_id": root["parent_process_instance_id"],
        "pid": 1800,
        "binary": "/usr/bin/parent",
        "role": "context",
    }
    parent.pop("parent_process_instance_id")
    parent["placeholder"] = doubt == "placeholder"
    incident["process_nodes"].append(parent)
    if doubt == "fallback":
        event = deepcopy(incident["evidence"][0]["event"])
        event.update(
            process_instance_id=parent["process_instance_id"],
            pid=1800,
            binary=parent["binary"],
            event_id="linux-vm-01:evt-000000000abc",
        )
        event.pop("parent_process_instance_id")
        event["attributes"]["identity_resolution"] = "pid_start_time"
        incident["evidence"].append(
            {"event_id": event["event_id"], "event": event, "role": "context"}
        )
    result = run(tmp_path, incident, manifest)
    findings = result["evidence_integrity"]["findings"]
    assert any(
        f["code"] == "OVERSTATED_CONFIDENCE" and "medium" in f["detail"]
        for f in findings
    )
    assert not any(f["code"].startswith("RULE_LINEAGE_") for f in findings)


def test_nonpositive_manifest_parent_pid_is_unknown(tmp_path, incident, manifest):
    manifest["steps"][2]["parent_pid"] = 0
    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["value"] == 1
    assert not result["processes"][2].get("parent_pid_conflict")
    assert result["relationships"][1]["classification"] == "UNVERIFIABLE"
    assert result["expected_edge_coverage"]["denominator"] == 4


def test_native_root_event_can_name_unpublished_parent(tmp_path, incident, manifest):
    root = incident["process_nodes"][0]
    parent = "linux-vm-01:sshd"
    root["parent_process_instance_id"] = parent
    incident["evidence"][0]["event"]["parent_process_instance_id"] = parent
    audit = run(tmp_path, incident, manifest)["evidence_integrity"]
    assert not any(f["location"] == "process_nodes/0" for f in audit["findings"])
    assert not any(f["code"] == "OVERSTATED_CONFIDENCE" for f in audit["findings"])


@pytest.mark.parametrize("fallback_index", [None, 0, 3])
def test_same_lineage_verifies_equal_native_or_fallback_ids(
    tmp_path, incident, manifest, monkeypatch, fallback_index
):
    from nexus_endpoint_core.rules import Lineage
    from nexus_eval import evidence

    steps = evidence.rule_steps().copy()
    key = ("NX-LIN-001", "1.0")
    steps[key] = steps[key].copy()
    steps[key]["read"] = steps[key]["read"].model_copy(
        update={"lineage": Lineage(relation="same", of="interp")}
    )
    monkeypatch.setattr(evidence, "rule_steps", lambda: steps)
    root = incident["evidence"][0]["event"]
    read = incident["evidence"][3]["event"]
    for field in (
        "process_instance_id",
        "parent_process_instance_id",
        "pid",
        "ppid",
        "binary",
    ):
        read[field] = root[field]
    if fallback_index is not None:
        event = incident["evidence"][fallback_index]["event"]
        event["attributes"]["identity_resolution"] = "pid_start_time"
        incident["gaps"].append(
            {
                "code": "IDENTITY_INFERRED",
                "message": "Fallback identity.",
                "related": [event["event_id"]],
            }
        )
    run(tmp_path, incident, manifest)
    report = json.loads((tmp_path / "report.json").read_text())
    audit = (
        report["runs"][0].get("evidence_integrity")
        or report["other_incident_audits"][0]["evidence_integrity"]
    )
    assert not any(
        f["code"].startswith("RULE_LINEAGE_") and f.get("reference") == read["event_id"]
        for f in audit["findings"]
    )
    confidence = [
        f["detail"] for f in audit["findings"] if f["code"] == "OVERSTATED_CONFIDENCE"
    ]
    assert bool(confidence) == (fallback_index is not None)
    assert all("medium" in detail for detail in confidence)


@pytest.mark.parametrize(
    "change,expected",
    [
        ("native", None),
        ("fallback", None),
        ("no_identity_gap", "MISSING_UNCERTAINTY_GAP"),
        ("no_parent_gap", "MISSING_UNCERTAINTY_GAP"),
        ("wrong_parent", "IRRELEVANT_RELATIONSHIP_EVIDENCE"),
        ("wrong_ppid", "IRRELEVANT_RELATIONSHIP_EVIDENCE"),
        ("observed", "OVERSTATED_EDGE_BASIS"),
        ("windows", "IRRELEVANT_RELATIONSHIP_EVIDENCE"),
        ("lifetime", "RELATIONSHIP_IDENTITY_CONFLICT"),
    ],
)
def test_non_start_parent_citation_mutations(incident, change, expected):
    from nexus_eval.evidence import Evidence

    from nexus_contracts import Incident

    edge = incident["relationships"][1]
    read = incident["evidence"][3]["event"]
    edge.update(
        evidence_event_ids=[read["event_id"]],
        basis="observed" if change == "observed" else "inferred",
    )
    incident["confidence"] = "medium"
    if change != "native":
        read["attributes"]["identity_resolution"] = "pid_start_time"
        if change != "no_identity_gap":
            incident["gaps"].append(
                {
                    "code": "IDENTITY_INFERRED",
                    "message": "Fallback.",
                    "related": [read["event_id"]],
                }
            )
    if change != "no_parent_gap":
        incident["gaps"].append(
            {
                "code": "PARENT_NOT_OBSERVED",
                "message": "Non-start link.",
                "related": [edge["to"]],
            }
        )
    if change == "wrong_parent":
        read["parent_process_instance_id"] = incident["root_process_instance_id"]
        read["ppid"] = 0
    if change == "wrong_ppid":
        read["ppid"] = 9999
    if change == "windows":
        incident["os"] = "windows"
        for item in incident["evidence"]:
            item["event"]["os"] = "windows"
    if change == "lifetime":
        # The fallback citation is the only event claiming this exact parent.
        # Its PID alone must not bypass independently known start/end bounds.
        incident["process_nodes"][2].pop("parent_process_instance_id")
        for item in incident["evidence"]:
            event = item["event"]
            if event is not read and event["process_instance_id"] == edge["to"]:
                event.pop("parent_process_instance_id", None)
                event["ppid"] = 0
        incident["process_nodes"][1]["end_time_utc"] = "2026-11-15T10:30:02.020Z"
    audit = Evidence(Incident.model_validate(incident)).audit()
    codes = {f["code"] for f in audit["findings"] if f["location"] == "relationships/1"}
    if expected:
        assert expected in codes
        assert 1 not in audit["passed_relationship_indices"]
        if change in ("no_parent_gap", "no_identity_gap"):
            assert any(
                f["code"] == "RULE_LINEAGE_UNVERIFIABLE"
                and f.get("reference") == read["event_id"]
                for f in audit["findings"]
            )
    else:
        assert not codes
        assert 1 in audit["passed_relationship_indices"]
        assert not any(f["code"].startswith("RULE_LINEAGE_") for f in audit["findings"])


@pytest.mark.parametrize("kind", ["missing", "zero", "placeholder"])
def test_unknown_or_placeholder_root_parent_still_requires_gap(incident, kind):
    from nexus_eval.evidence import Evidence

    from nexus_contracts import Incident

    root = incident["process_nodes"][0]
    event = incident["evidence"][0]["event"]
    if kind == "placeholder":
        incident["process_nodes"].append(
            {
                "process_instance_id": root["parent_process_instance_id"],
                "pid": event["ppid"],
                "binary": "<unknown>",
                "placeholder": True,
            }
        )
    else:
        root.pop("parent_process_instance_id")
        event.pop("parent_process_instance_id")
        event.pop("ppid")
        if kind == "zero":
            event["ppid"] = 0
    audit = Evidence(Incident.model_validate(incident)).audit()
    assert any(
        f["code"] == "MISSING_UNCERTAINTY_GAP" and f["location"] == "process_nodes/0"
        for f in audit["findings"]
    )
    assert any(f["code"] == "OVERSTATED_CONFIDENCE" for f in audit["findings"]) == (
        kind == "placeholder"
    )


def test_two_linked_anchors_allow_unknown_ppid(tmp_path, incident, manifest):
    bindings = incident["rule_matches"][0]["bindings"]
    del bindings["read"], bindings["net"]
    incident["evidence"][1]["event"]["ppid"] = 0
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "EVALUATED"
    assert result["relationships"][0]["classification"] == "VERIFIED_CORRECT"


def test_external_parent_ppid_zero_cannot_disprove_parent(tmp_path, incident, manifest):
    parent = incident["process_nodes"][0]["parent_process_instance_id"]
    shell = incident["process_nodes"][1]
    shell["parent_process_instance_id"] = parent
    incident["evidence"][1]["event"].update(parent_process_instance_id=parent, ppid=0)
    incident["relationships"][0]["from"] = parent
    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["value"] == 1
    assert result["relationships"][0]["classification"] == "UNVERIFIABLE"


def test_lineage_rejects_multiple_published_parents(tmp_path, incident, manifest):
    edge = incident["relationships"][1]
    incident["relationships"].append(
        edge | {"from": incident["root_process_instance_id"]}
    )
    result = run(tmp_path, incident, manifest)
    findings = result["evidence_integrity"]["findings"]
    ref = incident["rule_matches"][0]["bindings"]["read"]
    assert any(
        f["code"] == "RULE_LINEAGE_UNVERIFIABLE" and f.get("reference") == ref
        for f in findings
    )


def test_fallback_parent_disagreement_cannot_refute_native_citation(
    tmp_path, incident, manifest
):
    event = deepcopy(incident["evidence"][3]["event"])
    event["event_id"] = "linux-vm-01:evt-000000000abc"
    event["attributes"]["identity_resolution"] = "pid_start_time"
    event["parent_process_instance_id"] = incident["root_process_instance_id"]
    event["ppid"] = 9999
    incident["evidence"].append(
        {"event_id": event["event_id"], "event": event, "role": "context"}
    )
    incident["gaps"].append(
        {
            "code": "IDENTITY_INFERRED",
            "message": "Fallback.",
            "related": [event["event_id"]],
        }
    )
    incident["confidence"] = "medium"
    result = run(tmp_path, incident, manifest)
    assert result["evidence_integrity"]["status"] == "PASS"
    assert result["edge_precision"]["value"] == 1


@pytest.mark.parametrize("confidence", ["high", "medium"])
def test_omitted_matched_path_parent_caps_at_medium(
    tmp_path, incident, manifest, monkeypatch, confidence
):
    from nexus_eval import evidence

    steps = evidence.rule_steps().copy()
    key = ("NX-LIN-001", "1.0")
    steps[key] = steps[key].copy()
    steps[key]["read"] = steps[key]["read"].model_copy(update={"lineage": None})
    monkeypatch.setattr(evidence, "rule_steps", lambda: steps)
    del incident["relationships"][1]
    incident["confidence"] = confidence
    result = run(tmp_path, incident, manifest)
    findings = result["evidence_integrity"]["findings"]
    assert not any(f["code"].startswith("RULE_LINEAGE_") for f in findings)
    caps = [f["detail"] for f in findings if f["code"] == "OVERSTATED_CONFIDENCE"]
    assert bool(caps) == (confidence == "high")
    assert all("medium" in cap for cap in caps)
    assert result["edge_precision"]["value"] == 1
    assert result["expected_edge_coverage"]["value"] == 0.8


def test_native_non_start_claim_preserves_parent_lifetime_guard(
    tmp_path, incident, manifest
):
    reader = incident["process_nodes"][2]
    reader.pop("parent_process_instance_id")
    read = incident["evidence"][3]["event"]
    for item in incident["evidence"]:
        event = item["event"]
        if (
            event is not read
            and event["process_instance_id"] == reader["process_instance_id"]
        ):
            event.pop("parent_process_instance_id", None)
            event["ppid"] = 0
    incident["process_nodes"][1]["end_time_utc"] = "2026-11-15T10:30:02.020Z"
    result = run(tmp_path, incident, manifest)
    assert result["process_recall"]["numerator"] < 4
    assert any(
        f["code"] == "PARENT_PROCESS_LIFETIME_CONFLICT"
        and f.get("reference") == reader["process_instance_id"]
        for f in result["evidence_integrity"]["findings"]
    )


def test_native_child_of_contradiction_survives_unpublished_edge(
    tmp_path, incident, manifest, monkeypatch
):
    from nexus_endpoint_core.rules import Lineage
    from nexus_eval import evidence

    steps = evidence.rule_steps().copy()
    key = ("NX-LIN-001", "1.0")
    steps[key] = steps[key].copy()
    steps[key]["read"] = steps[key]["read"].model_copy(
        update={"lineage": Lineage(relation="child_of", of="interp")}
    )
    monkeypatch.setattr(evidence, "rule_steps", lambda: steps)
    del incident["relationships"][1]
    result = run(tmp_path, incident, manifest)
    findings = result["evidence_integrity"]["findings"]
    assert any(
        f["code"] == "RULE_LINEAGE_MISMATCH"
        and f.get("reference") == incident["rule_matches"][0]["bindings"]["read"]
        for f in findings
    )


@pytest.mark.parametrize(
    "case,confidence,lineage,conflict",
    [
        ("placeholder_disagreement", "medium", None, False),
        ("placeholder_consistent", "medium", None, False),
        ("native_disagreement", "low", "RULE_LINEAGE_MISMATCH", True),
        ("fallback_disagreement", "medium", None, False),
        ("placeholder_fabricated_parent", "medium", "RULE_LINEAGE_UNVERIFIABLE", False),
        ("placeholder_missing_edge", "medium", "RULE_LINEAGE_UNVERIFIABLE", False),
        ("placeholder_high", "high", None, False),
        ("placeholder_observed_edge", "medium", "RULE_LINEAGE_UNVERIFIABLE", False),
    ],
)
def test_a4a_child_ancestry_attribution_controls(
    incident, case, confidence, lineage, conflict
):
    from nexus_eval.evidence import Evidence

    from nexus_contracts import Incident

    child = incident["process_nodes"][2]
    edge = incident["relationships"][1]
    file_edge = incident["relationships"][3]
    read = incident["evidence"][3]["event"]
    parent = read["parent_process_instance_id"]
    child_id = child["process_instance_id"]
    placeholder = case.startswith("placeholder")
    if placeholder:
        child["placeholder"] = True
        child.pop("start_time_utc")
        child.pop("end_time_utc")
        incident["evidence"] = [
            item
            for item in incident["evidence"]
            if item["event"]["process_instance_id"] != child_id
            or item["event_id"] == read["event_id"]
        ]
        edge.update(basis="inferred", evidence_event_ids=[read["event_id"]])
        file_edge["basis"] = "inferred"
    extra = deepcopy(read)
    extra.pop("file")
    extra["event_id"] = "linux-vm-01:evt-000000000abc"
    extra.update(
        event_type="dns_query",
        dns={"query": "lab.local"},
        timestamp_utc="2026-11-15T10:30:02.042Z",
        parent_process_instance_id=(
            parent if case == "placeholder_consistent" else "linux-vm-01:other"
        ),
    )
    extra.pop("ppid", None)
    if case == "fallback_disagreement":
        extra["attributes"]["identity_resolution"] = "pid_start_time"
    incident["evidence"].append(
        {"event_id": extra["event_id"], "event": extra, "role": "context"}
    )
    incident["relationships"].append(
        {
            "type": "RESOLVED",
            "from": child_id,
            "to": "dns:lab.local",
            "basis": (
                "inferred"
                if placeholder or case == "fallback_disagreement"
                else "observed"
            ),
            "evidence_event_ids": [extra["event_id"]],
        }
    )
    incident["gaps"].append(
        {
            "code": "PARENT_NOT_OBSERVED",
            "message": "Parent attribution uncertain.",
            "related": [child_id, parent],
        }
    )
    if placeholder or case == "fallback_disagreement":
        incident["gaps"].append(
            {
                "code": "IDENTITY_INFERRED",
                "message": "Child identity uncertain.",
                "related": [child_id],
            }
        )
    if case == "fallback_disagreement":
        edge["basis"] = "inferred"
    if case == "placeholder_fabricated_parent":
        edge["from"] = incident["root_process_instance_id"]
    if case == "placeholder_missing_edge":
        incident["relationships"].remove(edge)
    if case == "placeholder_observed_edge":
        edge["basis"] = "observed"
    incident["confidence"] = confidence

    audit = Evidence(Incident.model_validate(incident)).audit()
    findings = audit["findings"]
    codes = {f["code"] for f in findings}
    lineage_codes = {
        f["code"] for f in findings if f["code"].startswith("RULE_LINEAGE_")
    }
    assert lineage_codes == ({lineage} if lineage else set())
    assert ("PROCESS_ANCESTRY_CONFLICT" in codes) == conflict
    if confidence == "high" or (lineage and confidence != "low"):
        assert "OVERSTATED_CONFIDENCE" in codes
    else:
        assert "OVERSTATED_CONFIDENCE" not in codes
    if case in (
        "placeholder_disagreement",
        "placeholder_consistent",
        "fallback_disagreement",
    ):
        assert audit["status"] == "PASS"
        assert 1 in audit["passed_relationship_indices"]
