"""Offline integration controls using the production A4a builder."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from nexus_endpoint_core import ProcessGraph, RuleEngine, load_rules
from nexus_endpoint_core.incident import IncidentBuilder
from test_eval import run

from nexus_contracts import HostEvent

ROOT = Path(__file__).resolve().parents[2]
ENDPOINT = "linux-vm-01"
START = datetime(2026, 11, 15, tzinfo=UTC)


def stamp(seconds):
    return (
        (START + timedelta(seconds=seconds))
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def fixture(scenario, *, launcher=False):
    l2 = scenario == "L2"
    binary = "/lab/bin/beacon-sim" if l2 else "/usr/bin/python3.11"
    ports = [9000] if l2 else list(range(9100, 9130))
    start = {
        "event_id": f"{ENDPOINT}:evt-000000000000",
        "endpoint_id": ENDPOINT,
        "os": "linux",
        "timestamp_utc": stamp(0),
        "event_type": "process_start",
        "process_instance_id": f"{ENDPOINT}:m8",
        "process_start_time_utc": stamp(0),
        "pid": 900,
        "binary": binary,
    }
    events = []
    if launcher:
        events.append(
            HostEvent.model_validate(
                start
                | {
                    "event_id": f"{ENDPOINT}:evt-ffffffffffff",
                    "process_instance_id": f"{ENDPOINT}:launcher",
                    "pid": 899,
                    "binary": "/usr/bin/bash",
                }
            )
        )
        start.update(parent_process_instance_id=f"{ENDPOINT}:launcher", ppid=899)
    events.append(HostEvent.model_validate(start))
    process = {
        "kind": "process",
        "pid": 900,
        "binary": binary,
        "observed_at_utc": stamp(0.1),
    }
    steps = [process]
    for offset, port in enumerate(ports, 1):
        bounds = {
            "start_utc": stamp(offset / 5 - 0.001),
            "end_utc": stamp(offset / 5 + 0.001),
        }
        steps.append(
            dict(
                kind="connection",
                pid=900,
                protocol="TCP",
                direction="outbound",
                src_ip="192.168.10.10",
                src_port=50000 + offset,
                dst_ip="192.168.20.10",
                dst_port=port,
                **bounds,
            )
        )
        if offset <= 15:
            network = {
                "protocol": "TCP",
                "direction": "outbound",
                "src_ip": "192.168.10.10",
                "src_port": 50000 + offset,
                "dst_ip": "192.168.20.10",
                "dst_port": port,
            }
            events.append(
                HostEvent.model_validate(
                    start
                    | {
                        "event_type": "network_connect",
                        "event_id": f"{ENDPOINT}:evt-{offset:012x}",
                        "timestamp_utc": stamp(offset / 5),
                        "network": network,
                    }
                )
            )
    rules = load_rules(ROOT / "contracts/rules", strict=True)
    graph = ProcessGraph()
    engine = RuleEngine(rules, endpoint_id=ENDPOINT)
    builder = IncidentBuilder(
        engine, os="linux", id_factory=lambda _: f"{ENDPOINT}:INC-m8"
    )
    for event in events:
        graph.apply(event)
        builder.process(graph, event, engine.evaluate(graph, event))
    (pending,) = builder.flush()
    incident = pending.to_dict()
    assert incident["rule_matches"][0]["rule_id"] == (
        "NX-LIN-003" if l2 else "NX-LIN-002"
    )
    return incident, {
        "scenario": scenario,
        "endpoint_id": ENDPOINT,
        "start_utc": stamp(0),
        "end_utc": stamp(7),
        "steps": steps,
        "planned_targets": [
            {"dst_ip": "192.168.20.10", "dst_port": port} for port in ports
        ],
    }


@pytest.mark.parametrize("scenario,count,total", [("L2", 1, 1), ("L3", 15, 30)])
def test_a4a_incident_is_associated_without_assuming_its_root(
    tmp_path, scenario, count, total
):
    incident, manifest = fixture(scenario)
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "EVALUATED"
    assert result["process_recall"]["value"] == 1
    assert result["root"]["classification"] == "UNVERIFIABLE"
    assert result["evidence_integrity"]["status"] == "PASS"
    assert (
        result["edge_precision"]["numerator"]
        == result["edge_precision"]["denominator"]
        == count
    )
    assert result["expected_edge_coverage"] == {
        "numerator": count,
        "denominator": total,
        "value": count / total,
    }
    assert len(result["unverified_expected_relationships"]) == total - count
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["provenance"] == {
        "caller_declared": "synthetic",
        "acquisition_verified": False,
    }


def audit_for(result, tmp_path):
    if result["status"] == "EVALUATED":
        return result["evidence_integrity"]
    report = json.loads((tmp_path / "report.json").read_text())
    return report["other_incident_audits"][0]["evidence_integrity"]


@pytest.mark.parametrize(
    "mutation",
    [
        "fourteen",
        "duplicate_port",
        "duplicate_binding",
        "missing_ref",
        "context",
        "type",
        "predicate",
        "different_destination",
        "different_process",
        "outside_window",
        "match_time",
        "unknown_version",
        "conflicting_id",
    ],
)
def test_bad_threshold_witnesses_cannot_certify_or_associate(tmp_path, mutation):
    incident, manifest = fixture("L3")
    match = incident["rule_matches"][0]
    bindings = match["bindings"]
    first, second = list(bindings.values())[:2]
    item = next(item for item in incident["evidence"] if item["event_id"] == first)
    event = item["event"]
    if mutation == "fourteen":
        bindings.pop("hit_001")
    elif mutation == "duplicate_port":
        event["network"]["dst_port"] = 9101
    elif mutation == "duplicate_binding":
        bindings["hit_001"] = second
    elif mutation == "missing_ref":
        bindings["hit_001"] = f"{ENDPOINT}:evt-ffffffffffff"
    elif mutation == "context":
        item["role"] = "context"
    elif mutation == "type":
        event["event_type"] = "dns_query"
        del event["network"]
        event["dns"] = {"query": "lab.example"}
    elif mutation == "predicate":
        event["network"]["direction"] = "inbound"
    elif mutation == "different_destination":
        event["network"]["dst_ip"] = "192.168.20.11"
    elif mutation == "different_process":
        original = incident["process_nodes"][0]
        new = original | {"pid": 901, "process_instance_id": f"{ENDPOINT}:other"}
        incident["process_nodes"].append(new)
        event.update(pid=new["pid"], process_instance_id=new["process_instance_id"])
    elif mutation == "outside_window":
        match["matched_at_utc"] = stamp(12)
        next(
            i["event"]
            for i in incident["evidence"]
            if i["event_id"] == bindings["hit_015"]
        )["timestamp_utc"] = stamp(12)
        manifest["end_utc"] = stamp(13)
    elif mutation == "match_time":
        match["matched_at_utc"] = stamp(3.001)
    elif mutation == "unknown_version":
        match["rule_version"] = "0.0"
    elif mutation == "conflicting_id":
        incident["evidence"].append(
            item | {"event": event | {"timestamp_utc": stamp(0.201)}}
        )
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "UNASSOCIATED"
    assert result["edge_precision"]["value"] is None
    (check,) = audit_for(result, tmp_path)["published_rule_witnesses"]
    assert check["status"] == "UNVERIFIED"


def test_repeated_event_does_not_inflate_threshold_or_metrics(tmp_path):
    incident, manifest = fixture("L3")
    incident["evidence"].append(incident["evidence"][-1])
    incident["relationships"].append(incident["relationships"][-1])
    # Core permits another event for an already counted value (e.g. trigger).
    # The repeated threshold value is permitted but the new event supplies no
    # credit without its own independent socket observation.
    match = incident["rule_matches"][0]
    last = next(
        item
        for item in incident["evidence"]
        if item["event_id"] == match["bindings"]["hit_015"]
    )
    new_id = f"{ENDPOINT}:evt-ffffffffffff"
    incident["evidence"].append(
        last | {"event_id": new_id, "event": last["event"] | {"event_id": new_id}}
    )
    match["bindings"]["hit_016"] = new_id
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "EVALUATED"
    assert (
        result["evidence_integrity"]["published_rule_witnesses"][0]["status"]
        == "VERIFIED"
    )
    assert result["edge_precision"]["denominator"] == 15
    assert len(result["duplicate_relationship_indices"]) == 1
    assert result["expected_edge_coverage"]["numerator"] == 15


@pytest.mark.parametrize(
    "mutation",
    [
        "pid",
        "endpoint",
        "interpreter",
        "no_binary",
        "time",
        "no_tuple",
        "no_bounds",
        "context",
        "ambiguous_nodes",
        "no_connection_step",
        "wrong_rule",
        "before_process_bounds",
    ],
)
def test_l2_requires_independent_process_and_activity(tmp_path, mutation):
    incident, manifest = fixture("L2")
    process, observation = manifest["steps"]
    if mutation == "endpoint":
        manifest["endpoint_id"] = "linux-vm-02"
    elif mutation == "pid":
        process["pid"] = observation["pid"] = 911
    elif mutation == "interpreter":
        process["invoked_binary"] = process["binary"]
        process["binary"] = "/usr/bin/python3.11"
    elif mutation == "no_binary":
        del process["binary"]
    elif mutation == "time":
        observation.update(start_utc=stamp(3), end_utc=stamp(4))
    elif mutation == "no_tuple":
        del observation["src_port"]
    elif mutation == "no_bounds":
        del observation["start_utc"]
        del observation["end_utc"]
    elif mutation == "context":
        next(
            item
            for item in incident["evidence"]
            if item["event"]["event_type"] == "network_connect"
        )["role"] = "context"
    elif mutation == "ambiguous_nodes":
        node = incident["process_nodes"][0]
        incident["process_nodes"].append(
            node | {"process_instance_id": f"{ENDPOINT}:reused"}
        )
    elif mutation == "no_connection_step":
        manifest["attempts"] = [
            {
                "pid": process["pid"],
                "outcome": "refused",
                "start_utc": stamp(0.199),
                "end_utc": stamp(0.201),
                "target": manifest["planned_targets"][0],
            }
        ]
        manifest["steps"].pop()
    elif mutation == "wrong_rule":
        incident["rule_matches"][0]["rule_id"] = "NX-LIN-001"
    elif mutation == "before_process_bounds":
        process["start_utc"] = stamp(0.010)
    result = run(tmp_path, incident, manifest)
    assert result["association"] == "UNASSOCIATED"
    assert result["process_recall"]["value"] is None
    if mutation == "no_tuple":
        assert result["manifest_observation_gaps"] == [
            {"manifest_step": 1, "missing_fields": ["src_port"]}
        ]


def test_l3_one_matching_socket_is_insufficient(tmp_path):
    incident, manifest = fixture("L3")
    manifest["steps"] = manifest["steps"][:2]
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "UNASSOCIATED"
    assert (
        audit_for(result, tmp_path)["published_rule_witnesses"][0]["status"]
        == "VERIFIED"
    )


def test_competing_incidents_remain_ambiguous(tmp_path):
    incident, manifest = fixture("L2")
    other = incident | {"incident_id": f"{ENDPOINT}:INC-competing"}
    result = run(tmp_path, [incident, other], manifest)
    assert result["status"] == "AMBIGUOUS_INCIDENT"
    assert result["expected_edge_coverage"]["value"] is None
    assert len(result["incident_candidates"]) == 2


def test_l2_scores_an_independently_declared_root_when_verified(tmp_path):
    incident, manifest = fixture("L2")
    process = manifest["steps"][0]
    manifest.update(root_pid=process["pid"], root_binary=process["binary"])
    assert run(tmp_path, incident, manifest)["root"]["classification"] == "CORRECT"


@pytest.mark.parametrize(
    "mutation",
    [
        "half_root",
        "bad_target",
        "failed_outcome",
        "wrong_owner",
        "bad_reference",
        "reversed_time",
    ],
)
def test_m8_rejects_malformed_manifest_observations(tmp_path, mutation):
    incident, manifest = fixture("L2")
    attempt = {
        "pid": 900,
        "outcome": "established",
        "connection_step": 1,
        "target": manifest["planned_targets"][0],
        "start_utc": stamp(0.198),
        "end_utc": stamp(0.202),
    }
    manifest["attempts"] = [attempt]
    if mutation == "half_root":
        manifest["root_pid"] = 900
    elif mutation == "bad_target":
        manifest["planned_targets"].append({"dst_ip": "example.net", "dst_port": 1})
    elif mutation == "failed_outcome":
        attempt["outcome"] = "timeout"
    elif mutation == "wrong_owner":
        attempt["pid"] = 901
    elif mutation == "bad_reference":
        attempt["connection_step"] = 0
    elif mutation == "reversed_time":
        attempt["end_utc"] = stamp(0.190)
    run(tmp_path, incident, manifest, expected_exit=2)


def test_l3_cli_reports_are_deterministic(tmp_path):
    incident, manifest = fixture("L3")
    run(tmp_path, incident, manifest)
    first = [(tmp_path / name).read_bytes() for name in ("report.json", "report.md")]
    run(tmp_path, incident, manifest)
    assert first == [
        (tmp_path / name).read_bytes() for name in ("report.json", "report.md")
    ]


def test_threshold_window_is_inclusive(tmp_path):
    incident, manifest = fixture("L3")
    match = incident["rule_matches"][0]
    stamp_at_limit = stamp(10.2)
    match["matched_at_utc"] = stamp_at_limit
    last_ref = match["bindings"]["hit_015"]
    next(
        item["event"] for item in incident["evidence"] if item["event_id"] == last_ref
    )["timestamp_utc"] = stamp_at_limit
    next(
        conn
        for conn in incident["connections"]
        if last_ref in conn["evidence_event_ids"]
    )["first_seen_utc"] = stamp_at_limit
    manifest["end_utc"] = stamp(11)
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "EVALUATED"
    assert (
        result["evidence_integrity"]["published_rule_witnesses"][0]["status"]
        == "VERIFIED"
    )
    assert result["expected_edge_coverage"]["numerator"] == 14
    assert result["edge_precision"]["value"] is None


def test_threshold_witnesses_after_run_do_not_anchor(tmp_path):
    incident, manifest = fixture("L3")
    manifest["steps"] = manifest["steps"][:3]
    manifest["end_utc"] = stamp(0.5)
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "UNASSOCIATED"
    assert (
        audit_for(result, tmp_path)["published_rule_witnesses"][0]["status"]
        == "VERIFIED"
    )


def test_l2_ambiguous_socket_occurrence_does_not_anchor(tmp_path):
    incident, manifest = fixture("L2")
    manifest["steps"].append(manifest["steps"][1] | {"end_utc": stamp(0.210)})
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "UNASSOCIATED"


def test_l2_expired_instance_does_not_hide_unique_run(tmp_path):
    incident, manifest = fixture("L2")
    node = incident["process_nodes"][0]
    incident["process_nodes"].append(
        node
        | {
            "process_instance_id": f"{ENDPOINT}:earlier",
            "start_time_utc": (START - timedelta(seconds=2))
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "end_time_utc": (START - timedelta(seconds=1))
            .isoformat(timespec="milliseconds")
            .replace("+00:00", "Z"),
            "role": "context",
        }
    )
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "EVALUATED"
    assert result["process_recall"]["value"] == 1
    assert result["processes"][0]["candidate_process_instance_ids"] == [
        node["process_instance_id"]
    ]


def test_core_ancestor_root_does_not_replace_observed_workload(tmp_path):
    incident, manifest = fixture("L2", launcher=True)
    assert incident["root_process_instance_id"] == f"{ENDPOINT}:launcher"
    result = run(tmp_path, incident, manifest)
    assert result["status"] == "EVALUATED"
    assert result["process_recall"]["value"] == 1
    assert result["expected_edge_coverage"]["value"] == 1
    assert result["root"]["classification"] == "UNVERIFIABLE"
