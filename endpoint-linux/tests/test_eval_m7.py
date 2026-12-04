"""M7 linked/shared-incident evaluation. Every input here is SYNTHETIC: canonical
contract fixtures and the M8 test builders, mutated in memory. No lab or live data."""

import json
from copy import deepcopy
from pathlib import Path

import pytest
from nexus_endpoint_core import ProcessGraph, RuleEngine, load_rules
from nexus_endpoint_core.incident import IncidentBuilder
from nexus_eval.compare import (
    precision,
    rule_anchors,
    run_supported,
    shared_edges,
    shared_incident_precision,
)
from nexus_eval.evidence import Evidence
from nexus_eval.inputs import load_incidents, load_runs
from test_eval import run as evaluate_cli
from test_eval_m8 import ENDPOINT, fixture, stamp

from nexus_contracts import HostEvent

ROOT = Path(__file__).resolve().parents[2]
L1_INCIDENT = ROOT / "contracts/fixtures/incident_linux_l1.json"
L1_MANIFEST = Path(__file__).parent / "data/eval/l1-synthetic-manifest.json"


def loaded(tmp_path, incident, manifest):
    """Return (run, evidence of the only incident version) through the real loaders."""
    inc, man = tmp_path / "incident.json", tmp_path / "manifest.json"
    inc.write_text(json.dumps(incident))
    man.write_text(json.dumps(manifest))
    _, groups = load_incidents(inc)
    ((version,),) = groups.values()
    (run,) = load_runs([man])
    return run, Evidence(version.incident)


def l1():
    return json.loads(L1_INCIDENT.read_text()), json.loads(L1_MANIFEST.read_text())


@pytest.mark.parametrize("scenario", ["L1", "L2", "L3"])
def test_rule_anchors_names_the_supporting_rule_match(tmp_path, scenario):
    incident, manifest = l1() if scenario == "L1" else fixture(scenario)
    run, evidence = loaded(tmp_path, incident, manifest)
    assert rule_anchors(run, evidence) == {0}
    assert run_supported(run, evidence) is True


@pytest.mark.parametrize("scenario", ["L1", "L2", "L3"])
def test_rule_anchors_reports_every_supporting_rule_match(tmp_path, scenario):
    incident, manifest = l1() if scenario == "L1" else fixture(scenario)
    incident["rule_matches"].append(deepcopy(incident["rule_matches"][0]))
    run, evidence = loaded(tmp_path, incident, manifest)
    assert rule_anchors(run, evidence) == {0, 1}


@pytest.mark.parametrize("scenario", ["L1", "L2", "L3"])
def test_rule_anchors_is_empty_for_another_endpoint(tmp_path, scenario):
    incident, manifest = l1() if scenario == "L1" else fixture(scenario)
    manifest["endpoint_id"] = "another-endpoint"
    run, evidence = loaded(tmp_path, incident, manifest)
    assert rule_anchors(run, evidence) == set()
    assert run_supported(run, evidence) is False


def test_rule_anchors_skips_a_rule_match_that_does_not_support_the_run(tmp_path):
    incident, manifest = l1()
    unrelated = deepcopy(incident["rule_matches"][0])
    unrelated["bindings"] = {}
    incident["rule_matches"].insert(0, unrelated)
    run, evidence = loaded(tmp_path, incident, manifest)
    assert rule_anchors(run, evidence) == {1}


# --- Synthetic L2 runs for shared-incident and version controls (design §3, §5) ---

BEACON = "/lab/bin/beacon-sim"


def connect_event(k, n, t, port, src_port):
    return {
        "event_id": f"{ENDPOINT}:evt-{k:04x}{n:08x}",
        "endpoint_id": ENDPOINT,
        "os": "linux",
        "timestamp_utc": stamp(t),
        "event_type": "network_connect",
        "process_instance_id": f"{ENDPOINT}:m7-{k}",
        "process_start_time_utc": stamp(0 if k == 0 else 20 * k),
        "pid": 900 + k,
        "binary": BEACON,
        "network": {
            "protocol": "TCP",
            "direction": "outbound",
            "src_ip": "192.168.10.10",
            "src_port": src_port,
            "dst_ip": "192.168.20.10",
            "dst_port": port,
        },
    }


def connection_step(k, t, port, src_port):
    return dict(
        kind="connection",
        pid=900 + k,
        protocol="TCP",
        direction="outbound",
        src_ip="192.168.10.10",
        src_port=src_port,
        dst_ip="192.168.20.10",
        dst_port=port,
        start_utc=stamp(t - 0.001),
        end_utc=stamp(t + 0.001),
    )


def l2_run(k):
    """SYNTHETIC: one L2 run (process m7-k starting at 20k s, one connect) built by A4a."""
    t0 = 20 * k
    start = {
        "event_id": f"{ENDPOINT}:evt-{k:04x}{0:08x}",
        "endpoint_id": ENDPOINT,
        "os": "linux",
        "timestamp_utc": stamp(t0),
        "event_type": "process_start",
        "process_instance_id": f"{ENDPOINT}:m7-{k}",
        "process_start_time_utc": stamp(t0),
        "pid": 900 + k,
        "binary": BEACON,
    }
    events = [start, connect_event(k, 1, t0 + 0.2, 9000 + k, 50000 + k)]
    rules = load_rules(ROOT / "contracts/rules", strict=True)
    graph, engine = ProcessGraph(), RuleEngine(rules, endpoint_id=ENDPOINT)
    builder = IncidentBuilder(engine, os="linux", id_factory=lambda _: f"{ENDPOINT}:INC-m7-{k}")
    for raw in events:
        event = HostEvent.model_validate(raw)
        graph.apply(event)
        builder.process(graph, event, engine.evaluate(graph, event))
    (pending,) = builder.flush()
    incident = pending.to_dict()
    manifest = {
        "scenario": "L2",
        "endpoint_id": ENDPOINT,
        "start_utc": stamp(t0),
        "end_utc": stamp(t0 + 7),
        "steps": [
            {"kind": "process", "pid": 900 + k, "binary": BEACON, "observed_at_utc": stamp(t0 + 0.1)},
            connection_step(k, t0 + 0.2, 9000 + k, 50000 + k),
        ],
        "planned_targets": [{"dst_ip": "192.168.20.10", "dst_port": 9000 + k}],
    }
    return incident, manifest


def add_fresh_match(incident, manifest, k, n, t, port):
    """SYNTHETIC: a second NX-LIN-003 match of run k on a new connect (its own rule_match)."""
    event = HostEvent.model_validate(connect_event(k, n, t, port, 51000 + n)).model_dump(
        mode="json", exclude_none=True
    )
    incident["evidence"].append({"event_id": event["event_id"], "role": "matched", "event": event})
    incident["relationships"].append(
        {
            "type": "CONNECTED_TO",
            "from": event["process_instance_id"],
            "to": f"net:192.168.20.10:{port}/TCP",
            "basis": "observed",
            "evidence_event_ids": [event["event_id"]],
        }
    )
    incident["rule_matches"].append(
        {
            "rule_id": "NX-LIN-003",
            "rule_version": "1.0",
            "matched_at_utc": stamp(t),
            "bindings": {"bin": f"{ENDPOINT}:evt-{k:04x}{0:08x}", "net": event["event_id"]},
        }
    )
    manifest["steps"].append(connection_step(k, t, port, 51000 + n))
    manifest["planned_targets"].append({"dst_ip": "192.168.20.10", "dst_port": port})


def merged(first, second, *, version=1):
    """SYNTHETIC: `second`'s run added to `first` as its own rule match (case B shape)."""
    result = deepcopy(first)
    for field in ("process_nodes", "relationships", "evidence", "connections", "rule_matches"):
        result[field] = result[field] + deepcopy(second[field])
    result["incident_version"] = version
    result["updated_at_utc"] = max(first["updated_at_utc"], second["updated_at_utc"])
    return result


def as_version(incident, version):
    return deepcopy(incident) | {"incident_version": version}


def by_manifest(report):
    return {row["manifest"]["name"]: row for row in report["runs"]}


def test_shared_incident_scores_each_run_and_excludes_only_proven_edges(tmp_path):
    (a, ma), (b, mb) = l2_run(0), l2_run(1)
    report = evaluate_cli(tmp_path, merged(a, b), [ma, mb])
    rows = by_manifest(report)
    assert report["status"] == "COMPLETED"
    for name, other in (("0.json", "1.json"), ("1.json", "0.json")):
        row = rows[name]
        assert row["status"] == "EVALUATED"
        assert "SHARED_INCIDENT" in row["diagnostics"]
        assert row["sharing_runs"] == ["0.json", "1.json"]
        assert row["process_recall"]["value"] == 1
        precision = row["edge_precision"]
        assert (precision["numerator"], precision["denominator"], precision["value"]) == (1, 1, 1.0)
        assert precision["excluded_edges"] == 1 == len(row["edges_attributed_to_other_runs"])
        (excluded,) = row["edges_attributed_to_other_runs"]
        assert excluded["classification"] == "UNVERIFIABLE"
        (justified,) = excluded["justified_by"]
        assert justified["manifest"]["name"] == other
        assert len(justified["manifest"]["sha256"]) == 64
        assert justified["classification"] == "VERIFIED_CORRECT"
        assert row["expected_edge_coverage"]["value"] == 1
        assert (
            row["shared_incident_precision"]["numerator"],
            row["shared_incident_precision"]["denominator"],
        ) == (2, 2)
    assert rows["0.json"]["incident"] == rows["1.json"]["incident"]
    assert not report["other_incident_audits"]


def test_omitting_the_other_manifest_changes_only_the_unverifiable_count(tmp_path):
    (a, ma), (b, mb) = l2_run(0), l2_run(1)
    incident = merged(a, b)
    (tmp_path / "both").mkdir()
    (tmp_path / "alone").mkdir()
    both = by_manifest(evaluate_cli(tmp_path / "both", incident, [ma, mb]))["0.json"]
    alone = evaluate_cli(tmp_path / "alone", incident, ma)
    assert alone["status"] == "EVALUATED"
    assert "SHARED_INCIDENT" not in alone["diagnostics"]
    assert "excluded_edges" not in alone["edge_precision"]
    assert "edges_attributed_to_other_runs" not in alone
    for field in ("process_recall", "expected_edge_coverage", "root"):
        assert alone[field] == both[field]
    p_alone, p_both = alone["edge_precision"], both["edge_precision"]
    assert p_alone["numerator"] == p_both["numerator"]
    assert p_alone["incorrect"] == p_both["incorrect"]
    assert p_alone["unverifiable"] - p_both["unverifiable"] == p_both["excluded_edges"] == 1
    assert p_alone["value"] is None and p_alone["lower_bound"] == 0.5


def test_one_rule_match_anchoring_two_runs_stays_ambiguous(tmp_path):
    a, ma = l2_run(0)
    twin = deepcopy(ma) | {"end_utc": stamp(8)}
    report = evaluate_cli(tmp_path, a, [ma, twin])
    for row in report["runs"]:
        assert row["status"] == "AMBIGUOUS_INCIDENT"
        assert row["diagnostics"][:2] == ["AMBIGUOUS_RUN_ASSOCIATION", "RULE_MATCH_ANCHORS_MULTIPLE_RUNS"]
        assert row["process_recall"]["value"] is None


def test_runs_whose_anchors_share_a_process_stay_ambiguous(tmp_path):
    a, ma = l2_run(0)
    mb = deepcopy(ma) | {"end_utc": stamp(15)}
    mb["steps"] = [mb["steps"][0]]
    add_fresh_match(a, mb, 0, 2, 10.2, 9500)
    report = evaluate_cli(tmp_path, a, [ma, mb])
    for row in report["runs"]:
        assert row["status"] == "AMBIGUOUS_INCIDENT"
        assert "RUN_ANCHORS_SHARE_PROCESSES" in row["diagnostics"]


# --- Version-span controls V1-V5 (design §3 step 4) ---


def test_v1_later_version_adding_another_runs_anchor_is_shared_not_ambiguous(tmp_path):
    (a, ma), (b, mb) = l2_run(0), l2_run(1)
    report = evaluate_cli(tmp_path, [a, merged(a, b, version=2)], [ma, mb])
    rows = by_manifest(report)
    assert [rows[n]["status"] for n in ("0.json", "1.json")] == ["EVALUATED"] * 2
    assert rows["0.json"]["incident"]["version"] == rows["1.json"]["incident"]["version"] == 2
    assert "ANCHOR_ADDED_IN_LATER_VERSION" not in rows["0.json"]["diagnostics"]
    assert "ANCHOR_ADDED_IN_LATER_VERSION" in rows["1.json"]["diagnostics"]
    assert rows["1.json"]["anchor_added_in_version"] == 2
    for row in rows.values():
        assert "SUPERSEDED_INCIDENT_VERSIONS" in row["diagnostics"]
        assert "SHARED_INCIDENT" in row["diagnostics"]
        assert "version_anchor_changes" not in row
    assert [(i["version"], i["status"]) for i in report["other_incident_audits"]] == [(1, "SUPERSEDED")]


def test_v2_later_version_adding_a_fresh_match_of_the_same_run(tmp_path):
    a, ma = l2_run(0)
    newer = as_version(a, 2)
    add_fresh_match(newer, ma, 0, 2, 3.2, 9500)
    result = evaluate_cli(tmp_path, [a, newer], ma)
    assert result["status"] == "EVALUATED"
    assert result["incident"]["version"] == 2
    assert result["diagnostics"] == ["SUPERSEDED_INCIDENT_VERSIONS"]
    assert result["expected_edge_coverage"]["value"] == 1


def test_v3_disappeared_anchor_stays_ambiguous_even_if_replaced_by_a_fresh_one(tmp_path):
    a, ma = l2_run(0)
    newer = as_version(a, 2)
    add_fresh_match(newer, ma, 0, 2, 3.2, 9500)
    newer["rule_matches"].pop(0)
    result = evaluate_cli(tmp_path, [a, newer], ma)
    assert result["status"] == "AMBIGUOUS_INCIDENT"
    assert "VERSION_ANCHORS_CHANGED" in result["diagnostics"]
    assert [c["reason"] for c in result["version_anchor_changes"]] == ["ANCHOR_DISAPPEARED"]
    assert result["version_anchor_changes"][0]["runs"] == ["manifest.json"]


def test_v3_disappeared_anchor_without_replacement_keeps_todays_code(tmp_path):
    a, ma = l2_run(0)
    newer = as_version(a, 2)
    newer["rule_matches"][0]["bindings"].pop("net")  # a different match that anchors nothing
    result = evaluate_cli(tmp_path, [a, newer], ma)
    assert result["status"] == "AMBIGUOUS_INCIDENT"
    assert result["diagnostics"] == ["LATEST_VERSION_HAS_NO_RUN_ANCHOR", "VERSION_ANCHORS_CHANGED"]


def test_v4_rule_match_present_but_no_longer_anchoring_its_run_is_replaced(tmp_path):
    a, ma = l2_run(0)
    newer = as_version(a, 2)
    newer["process_nodes"][0]["pid"] = 4242          # the node changes; the bound evidence does not
    result = evaluate_cli(tmp_path, [a, newer], ma)
    assert result["status"] == "AMBIGUOUS_INCIDENT"
    assert [c["reason"] for c in result["version_anchor_changes"]] == ["ANCHOR_REPLACED"]


def test_v5_contradicted_bound_event_stays_ambiguous(tmp_path):
    a, ma = l2_run(0)
    newer = as_version(a, 2)
    newer["evidence"][1]["event"]["timestamp_utc"] = stamp(0.3)
    result = evaluate_cli(tmp_path, [a, newer], ma)
    assert result["status"] == "AMBIGUOUS_INCIDENT"
    assert "ANCHOR_CONTRADICTED" in {c["reason"] for c in result["version_anchor_changes"]}


def test_single_run_with_identical_later_version_is_unchanged(tmp_path):
    a, ma = l2_run(0)
    result = evaluate_cli(tmp_path, [a, as_version(a, 2)], ma)
    assert result["status"] == "EVALUATED"
    assert result["diagnostics"] == ["SUPERSEDED_INCIDENT_VERSIONS"]
    assert "anchor_added_in_version" not in result


# --- §5 worked example, as pure verdict rows (SYNTHETIC) ---


def rows(verdicts):
    return [
        {
            "relationship_index": i,
            "type": "CONNECTED_TO",
            "from": "p",
            "to": f"net:192.168.20.10:{9000 + i}/TCP",
            "classification": v,
            "manifest_steps": [i] if v == "VERIFIED_CORRECT" else [],
            "evidence_event_ids": [f"e{i}"],
        }
        for i, v in enumerate(verdicts, 1)
    ]


C, X, U = "VERIFIED_CORRECT", "VERIFIED_INCORRECT", "UNVERIFIABLE"
AGAINST_A = [C, C, C, C, X, U, U, U, U, U]  # e1..e10
AGAINST_B = [U, U, U, U, U, C, C, C, X, U]


class FakeRun:
    def __init__(self, name):
        self.source = {"name": name, "sha256": name * 8}


def test_section5_worked_example():
    edges = {0: rows(AGAINST_A), 1: rows(AGAINST_B)}
    runs = [FakeRun("A"), FakeRun("B")]
    expected = {0: ((4, 1, 2), 3, 4 / 7), 1: ((3, 1, 2), 4, 3 / 6)}
    for run_index, (counts, excluded_count, bound) in expected.items():
        kept, excluded, differ = shared_edges(run_index, [0, 1], edges, runs)
        p = precision(deepcopy(kept))
        assert (p["numerator"], p["incorrect"], p["unverifiable"]) == counts
        assert p["value"] is None and p["lower_bound"] == pytest.approx(bound)
        assert len(excluded) == excluded_count and not differ
        assert all(e["justified_by"][0]["manifest"]["name"] == "AB"[1 - run_index] for e in excluded)
    alone = precision(rows(AGAINST_A))
    assert (alone["numerator"], alone["incorrect"], alone["unverifiable"]) == (4, 1, 5)
    shared = shared_incident_precision([0, 1], edges)
    assert (shared["numerator"], shared["incorrect"], shared["unverifiable"]) == (7, 2, 1)
    assert shared["lower_bound"] == pytest.approx(0.7)


def test_incorrect_for_a_and_correct_for_b_stays_incorrect_in_a():
    edges = {0: rows([X]), 1: rows([C])}
    kept, excluded, differ = shared_edges(0, [0, 1], edges, [FakeRun("A"), FakeRun("B")])
    assert [r["classification"] for r in kept] == [X] and not excluded and differ


def test_edge_correct_for_two_other_runs_is_excluded_once_with_both_manifests():
    edges = {0: rows([U]), 1: rows([C]), 2: rows([C])}
    kept, excluded, _ = shared_edges(0, [0, 1, 2], edges, [FakeRun(n) for n in "ABC"])
    assert not kept and len(excluded) == 1
    assert [j["manifest"]["name"] for j in excluded[0]["justified_by"]] == ["B", "C"]


def test_markdown_reports_excluded_edges_sharing_and_version_changes(tmp_path):
    (a, ma), (b, mb) = l2_run(0), l2_run(1)
    evaluate_cli(tmp_path, merged(a, b), [ma, mb])
    text = (tmp_path / "report.md").read_text()
    assert text.count("1 edges excluded, proven correct for another supplied run.") == 2
    assert text.count("Shared incident — runs 0.json, 1.json.") == 2
    assert "VERIFIED_CORRECT for 1.json (SHA-256 `" in text
    (tmp_path / "v").mkdir()
    newer = as_version(a, 2)
    newer["evidence"][1]["event"]["timestamp_utc"] = stamp(0.3)
    evaluate_cli(tmp_path / "v", [a, newer], ma)
    text = (tmp_path / "v" / "report.md").read_text()
    assert "version 1 → 2 — ANCHOR_CONTRADICTED for NX-LIN-003 rule match 0" in text
