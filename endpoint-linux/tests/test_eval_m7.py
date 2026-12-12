"""M7 linked/shared-incident evaluation. Every input here is SYNTHETIC: canonical
contract fixtures and the M8 test builders, mutated in memory. No lab or live data."""

import json
from copy import deepcopy
from pathlib import Path

import pytest
from nexus_endpoint_core import ProcessGraph, RuleEngine, load_rules
from nexus_endpoint_core.incident import IncidentBuilder
from nexus_eval.compare import (
    match_processes,
    precision,
    rule_anchors,
    run_supported,
    shared_edges,
    shared_incident_precision,
)
from nexus_eval.evidence import Evidence
from nexus_eval.inputs import load_incidents, load_runs
from nexus_eval.linked import combine_processes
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
        # Review item 2: an UNVERIFIABLE row states why; these lack evidence only.
        | ({"reason": "Source process was not independently identified."} if v == U else {})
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
    assert text.count("each counted once across its runs: 2 correct, 0 incorrect, 0 unverifiable of 2") == 2
    assert "VERIFIED_CORRECT for 1.json (SHA-256 `" in text
    (tmp_path / "v").mkdir()
    newer = as_version(a, 2)
    newer["evidence"][1]["event"]["timestamp_utc"] = stamp(0.3)
    evaluate_cli(tmp_path / "v", [a, newer], ma)
    text = (tmp_path / "v" / "report.md").read_text()
    assert "version 1 → 2 — ANCHOR_CONTRADICTED for NX-LIN-003 rule match 0" in text


# --- Case A: one run across linked incidents (design §2-§4). SYNTHETIC L3 chains. ---


def l3_incident(offsets, incident_id, related=()):
    """SYNTHETIC: the M8 L3 scanner (same event IDs and tuples as test_eval_m8.fixture),
    built by A4a from its start plus the connects at `offsets` (1-based, port 9099+n)."""
    start = {
        "event_id": f"{ENDPOINT}:evt-000000000000",
        "endpoint_id": ENDPOINT,
        "os": "linux",
        "timestamp_utc": stamp(0),
        "event_type": "process_start",
        "process_instance_id": f"{ENDPOINT}:m8",
        "process_start_time_utc": stamp(0),
        "pid": 900,
        "binary": "/usr/bin/python3.11",
    }
    events = [start] + [
        start
        | {
            "event_type": "network_connect",
            "event_id": f"{ENDPOINT}:evt-{n:012x}",
            "timestamp_utc": stamp(n / 5),
            "network": {
                "protocol": "TCP",
                "direction": "outbound",
                "src_ip": "192.168.10.10",
                "src_port": 50000 + n,
                "dst_ip": "192.168.20.10",
                "dst_port": 9099 + n,
            },
        }
        for n in offsets
    ]
    rules = load_rules(ROOT / "contracts/rules", strict=True)
    graph, engine = ProcessGraph(), RuleEngine(rules, endpoint_id=ENDPOINT)
    builder = IncidentBuilder(engine, os="linux", id_factory=lambda _: incident_id)
    for raw in events:
        event = HostEvent.model_validate(raw)
        graph.apply(event)
        builder.process(graph, event, engine.evaluate(graph, event))
    (pending,) = builder.flush()
    incident = pending.to_dict()
    assert incident["rule_matches"][0]["rule_id"] == "NX-LIN-002"
    incident["related_incident_ids"] = list(related)
    return incident


I1, I2, I3 = (f"{ENDPOINT}:INC-l3-{n}" for n in (1, 2, 3))


def l3_chain():
    first = l3_incident(range(1, 16), I1)
    second = l3_incident(range(16, 31), I2, related=[I1])
    return first, second, fixture("L3")[1]


def test_case_a_combines_linked_members_and_counts_each_observation_once(tmp_path):
    first, second, manifest = l3_chain()
    report = evaluate_cli(tmp_path, [first, second], {"m": manifest}["m"])
    row = report if "runs" not in report else report["runs"][0]
    assert row["status"] == "EVALUATED"
    assert row["diagnostics"][0] == "LINKED_INCIDENTS"
    assert row["incident"]["incident_id"] == I1
    assert [m["incident_id"] for m in row["member_incidents"]] == [I1, I2]
    assert row["process_recall"]["value"] == 1
    assert row["expected_edge_coverage"] == {"numerator": 30, "denominator": 30, "value": 1.0}
    precision_ = row["edge_precision"]
    assert (precision_["numerator"], precision_["denominator"], precision_["value"]) == (30, 30, 1.0)
    assert [m["expected_edge_coverage"]["numerator"] for m in row["member_metrics"]] == [15, 15]
    assert row["root"]["classification"] == "UNVERIFIABLE"
    assert [r["classification"] for r in row["member_roots"]] == ["UNVERIFIABLE"] * 2
    assert "evidence_integrity" not in row
    assert "cross_incident_conflicts" not in row
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["report_format_version"] == "3.0"
    assert report["other_incident_audits"] == []
    assert report["incident_links"] == {
        "links": [{"incident_id": I2, "related_incident_ids": [I1], "usable": True}]
    }


def test_case_a_is_independent_of_input_order(tmp_path):
    first, second, manifest = l3_chain()
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = evaluate_cli(tmp_path / "a", [first, second], manifest)
    b = evaluate_cli(tmp_path / "b", [second, first], manifest)
    for row in (a, b):
        for member in row["member_incidents"]:
            member.pop("input_indices")
        row["incident"].pop("input_indices")
        for item in [*row["member_metrics"], *row["incident_candidates"]]:
            item.pop("input_indices")
    assert a == b


def test_unlinked_incidents_that_both_anchor_stay_ambiguous(tmp_path):
    first, second, manifest = l3_chain()
    second["related_incident_ids"] = []
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert row["status"] == "AMBIGUOUS_INCIDENT"
    assert row["diagnostics"] == ["AMBIGUOUS_RUN_ASSOCIATION"]


def test_missing_predecessor_leaves_the_successor_on_its_own(tmp_path):
    _, second, manifest = l3_chain()
    row = evaluate_cli(tmp_path, second, manifest)
    assert row["status"] == "EVALUATED"
    assert "LINKED_INCIDENTS" not in row["diagnostics"]
    assert row["expected_edge_coverage"]["numerator"] == 15
    report = json.loads((tmp_path / "report.json").read_text())
    (link,) = report["incident_links"]["links"]
    assert link["diagnostic"] == "RELATED_INCIDENT_NOT_SUPPLIED" and not link["usable"]


@pytest.mark.parametrize(
    "change,code",
    [
        ("multiple", "MULTIPLE_RELATED_INCIDENTS"),
        ("cycle", "RELATED_INCIDENT_CYCLE"),
        ("self", "RELATED_INCIDENT_CYCLE"),
    ],
)
def test_unusable_links_leave_both_anchors_ambiguous(tmp_path, change, code):
    first, second, manifest = l3_chain()
    if change == "multiple":
        second["related_incident_ids"] = [I1, f"{ENDPOINT}:INC-other"]
    elif change == "cycle":
        first["related_incident_ids"] = [I2]
    else:
        second["related_incident_ids"] = [I2]
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert row["status"] == "AMBIGUOUS_INCIDENT"
    assert "UNUSABLE_INCIDENT_LINK" in row["diagnostics"]
    report = json.loads((tmp_path / "report.json").read_text())
    assert code in {link.get("diagnostic") for link in report["incident_links"]["links"]}


def test_foreign_endpoint_predecessor_is_not_linked(tmp_path):
    first, second, manifest = l3_chain()
    first["endpoint_id"] = "linux-vm-02"
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert row["status"] == "EVALUATED" and row["incident"]["incident_id"] == I2
    report = json.loads((tmp_path / "report.json").read_text())
    (link,) = report["incident_links"]["links"]
    assert link["diagnostic"] == "RELATED_INCIDENT_ENDPOINT_MISMATCH"


def test_provisional_link_added_in_a_later_version_is_unusable(tmp_path):
    first, second, manifest = l3_chain()
    unlinked = deepcopy(second) | {"related_incident_ids": []}
    row = evaluate_cli(tmp_path, [first, unlinked, as_version(second, 2)], manifest)
    assert row["status"] == "AMBIGUOUS_INCIDENT"
    report = json.loads((tmp_path / "report.json").read_text())
    (link,) = report["incident_links"]["links"]
    assert link["diagnostic"] == "RELATED_INCIDENT_LINK_CHANGED" and not link["usable"]


def test_successor_detected_before_its_predecessor_stays_linked(tmp_path):
    first, second, manifest = l3_chain()
    second["detected_at_utc"] = stamp(-60)
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert row["status"] == "EVALUATED" and "LINKED_INCIDENTS" in row["diagnostics"]


def test_copied_detection_in_successor_earns_no_anchor(tmp_path):
    first, _, manifest = l3_chain()
    copy = deepcopy(first) | {"incident_id": I2, "related_incident_ids": [I1]}
    row = evaluate_cli(tmp_path, [first, copy], manifest)
    assert row["status"] == "EVALUATED"
    assert "REPEATED_DETECTION_IN_LINKED_INCIDENT" in row["diagnostics"]
    assert "LINKED_INCIDENTS" not in row["diagnostics"]
    assert row["incident"]["incident_id"] == I1
    assert row["expected_edge_coverage"]["numerator"] == 15


def test_anchors_on_two_branches_stay_ambiguous(tmp_path):
    first, second, manifest = l3_chain()
    third = deepcopy(second) | {"incident_id": I3}
    row = evaluate_cli(tmp_path, [first, second, third], manifest)
    assert row["status"] == "AMBIGUOUS_INCIDENT"
    assert "LINKED_ANCHORS_ON_DIVERGENT_BRANCHES" in row["diagnostics"]
    report = json.loads((tmp_path / "report.json").read_text())
    assert {link.get("diagnostic") for link in report["incident_links"]["links"]} == {
        "RELATED_INCIDENT_BRANCH"
    }


def test_non_anchoring_incident_between_members_earns_nothing(tmp_path):
    first, second, manifest = l3_chain()
    middle, _ = l2_run(5)
    middle["incident_id"] = f"{ENDPOINT}:INC-mid"
    middle["related_incident_ids"] = [I1]
    second["related_incident_ids"] = [middle["incident_id"]]
    report = evaluate_cli(tmp_path, [first, middle, second], manifest)
    row = report
    assert row["status"] == "EVALUATED"
    assert [m["incident_id"] for m in row["linked_non_anchoring_incidents"]] == [middle["incident_id"]]
    assert row["expected_edge_coverage"]["numerator"] == 30
    full = json.loads((tmp_path / "report.json").read_text())
    assert [(a["incident_id"], a["status"]) for a in full["other_incident_audits"]] == [
        (middle["incident_id"], "LINKED_NO_RUN_ANCHOR")
    ]


def test_same_event_id_with_different_content_gets_no_credit(tmp_path):
    first, second, manifest = l3_chain()
    second["evidence"][0]["event"]["command_line"] = "edited"
    assert second["evidence"][0]["event"]["event_type"] == "process_start"
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert row["status"] == "EVALUATED"
    assert "EVENT_ID_CONTENT_CONFLICT" in row["diagnostics"]
    assert row["processes"][0]["reason_code"] == "CROSS_INCIDENT_CONFLICT"
    assert row["process_recall"]["numerator"] == 0


def renormalized(item, **changes):
    event = deepcopy(item["event"]) | {"event_id": item["event_id"][:-4] + "beef"}
    event["network"] = event["network"] | changes.pop("network", {})
    event |= changes
    return {"event_id": event["event_id"], "role": "context", "event": event}


def test_changed_tuple_under_a_new_event_id_is_a_different_observation(tmp_path):
    first, second, manifest = l3_chain()
    connect = next(i for i in first["evidence"] if i["event"]["event_type"] == "network_connect")
    second["evidence"].append(renormalized(connect, network={"src_port": 40000}))
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert "CONFLICTING_LINKED_REPRESENTATION" not in row["diagnostics"]
    assert row["expected_edge_coverage"]["numerator"] == 30


def test_same_key_with_different_ppid_is_a_conflict_and_withholds_that_socket(tmp_path):
    first, second, manifest = l3_chain()
    connect = next(i for i in first["evidence"] if i["event"]["event_type"] == "network_connect")
    # Both copies must give the field: a field missing from one copy is not a conflict.
    connect["event"]["ppid"] = 1
    second["evidence"].append(renormalized(connect, ppid=2))
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert "CONFLICTING_LINKED_REPRESENTATION" in row["diagnostics"]
    assert row["expected_edge_coverage"]["numerator"] == 29
    (conflict,) = row["cross_incident_conflicts"]
    assert conflict["fields"] == ["ppid"]


def test_key_collision_inside_a_member_is_not_merged(tmp_path):
    first, second, manifest = l3_chain()
    connect = next(i for i in second["evidence"] if i["event"]["event_type"] == "network_connect")
    second["evidence"].append(renormalized(connect))
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert "OBSERVATION_KEY_COLLISION" in row["diagnostics"]
    assert "CONFLICTING_LINKED_REPRESENTATION" not in row["diagnostics"]


# --- Case A root (design §4) on the canonical L1 fixture (SYNTHETIC copies) ---


def l1_chain():
    incident, manifest = l1()
    successor = deepcopy(incident)
    successor["incident_id"] = incident["incident_id"] + "-next"
    successor["related_incident_ids"] = [incident["incident_id"]]
    match = successor["rule_matches"][0]
    match["matched_at_utc"] = match["matched_at_utc"].replace(".000Z", ".001Z")  # its own detection
    return incident, successor, manifest


def test_root_correct_in_both_members(tmp_path):
    incident, successor, manifest = l1_chain()
    row = evaluate_cli(tmp_path, [incident, successor], manifest)
    assert row["status"] == "EVALUATED" and "LINKED_INCIDENTS" in row["diagnostics"]
    assert row["root"]["classification"] == "CORRECT"
    assert [r["classification"] for r in row["member_roots"]] == ["CORRECT", "CORRECT"]


def test_root_correct_and_incorrect_is_mixed(tmp_path):
    incident, successor, manifest = l1_chain()
    successor["root_process_instance_id"] = "linux-vm-01:exec-bash01"
    row = evaluate_cli(tmp_path, [incident, successor], manifest)
    assert row["root"]["classification"] == "MIXED"
    assert "LINKED_INCIDENT_ROOTS_DISAGREE" in row["diagnostics"]
    assert row["member_metrics"][1]["root"]["classification"] == "INCORRECT"


def test_member_without_the_expected_root_process_is_unverifiable():
    from nexus_contracts import Incident
    from nexus_eval.linked import combine_roots

    incident, successor, manifest = l1_chain()
    successor["process_nodes"] = successor["process_nodes"][1:]
    successor["root_process_instance_id"] = "linux-vm-01:exec-bash01"
    tmp = Path(__import__("tempfile").mkdtemp())
    (tmp / "m.json").write_text(json.dumps(manifest))
    (run,) = load_runs([tmp / "m.json"])
    members = [
        (model, Evidence(model))
        for model in (Incident.model_validate(incident), Incident.model_validate(successor))
    ]
    result, member_roots, diagnostics = combine_roots(
        run, members, {run.root: "linux-vm-01:exec-py01"}, set()
    )
    assert [r["classification"] for r in member_roots] == ["CORRECT", "UNVERIFIABLE"]
    assert member_roots[1]["reason_code"] == "EXPECTED_ROOT_NOT_IN_INCIDENT"
    assert result["classification"] == "CORRECT"
    assert diagnostics == ["ROOT_UNVERIFIABLE_IN_SOME_MEMBERS"]


# --- §4 worked example, as pure verdict rows (SYNTHETIC) ---


def claim_rows(spec):
    return [
        {
            "relationship_index": i,
            "type": kind,
            "from": source,
            "to": target,
            "basis": "observed",
            "evidence_event_ids": [f"{source}-{i}"],
            "classification": verdict,
            "reason": "synthetic",
            "manifest_steps": steps if verdict == C else [],
        }
        for i, (kind, source, target, verdict, steps) in enumerate(spec)
    ]


class FakeIncident:
    def __init__(self, name):
        self.incident_id, self.incident_version = name, 1


def test_section4_worked_example():
    from nexus_eval.linked import combine_claims

    t1, t3, t9 = "net:10.0.0.1:1/TCP", "net:10.0.0.3:3/TCP", "net:10.0.0.9:9/TCP"
    i1 = claim_rows(
        [
            ("PARENT_OF", "p1", "p2", C, [1, 2]),
            ("PARENT_OF", "p2", "p3", C, [2, 3]),
            ("CONNECTED_TO", "p3", t1, C, [5]),
        ]
    )
    i2 = claim_rows(
        [
            ("PARENT_OF", "p3", "p4", C, [3, 4]),
            ("PARENT_OF", "p4", "p5", C, [4, 5]),
            ("CONNECTED_TO", "p5", t3, C, [6]),
            ("CONNECTED_TO", "p3", t1, X, []),
            ("CONNECTED_TO", "p5", t9, U, []),
        ]
    )
    combined = combine_claims([(FakeIncident("I1"), i1), (FakeIncident("I2"), i2)])
    assert len(combined) == 7
    p = precision(deepcopy(combined))
    assert (p["numerator"], p["incorrect"], p["unverifiable"], p["denominator"]) == (5, 1, 1, 7)
    assert p["value"] is None and p["lower_bound"] == pytest.approx(5 / 7)
    differ = [row for row in combined if row.get("linked_verdicts_differ")]
    assert [(row["from"], row["classification"]) for row in differ] == [("p3", X)]
    covered = {tuple(row["manifest_steps"]) for row in combined if row["classification"] == C}
    assert len(covered) == 5 and (5,) not in covered            # L5 withheld: 5/6
    without_g = combine_claims([(FakeIncident("I1"), i1), (FakeIncident("I2"), i2[:3] + i2[4:])])
    p = precision(deepcopy(without_g))
    assert (p["numerator"], p["denominator"]) == (6, 7) and p["lower_bound"] == pytest.approx(6 / 7)


def test_same_correct_claim_in_both_members_counts_once():
    from nexus_eval.linked import combine_claims

    rows = claim_rows([("PARENT_OF", "p1", "p2", C, [1, 2])])
    combined = combine_claims([(FakeIncident("I1"), rows), (FakeIncident("I2"), deepcopy(rows))])
    p = precision(combined)
    assert (p["numerator"], p["denominator"]) == (1, 1)


def test_markdown_lists_linked_members(tmp_path):
    first, second, manifest = l3_chain()
    evaluate_cli(tmp_path, [first, second], manifest)
    text = (tmp_path / "report.md").read_text()
    assert f"Linked incidents, predecessor first — **{I1}** version 1; **{I2}** version 1." in text
    assert f"- Alone, {I1}: recall 1/1 (100.0%)" in text
    assert "## Incident links" in text


def test_continuation_that_is_one_runs_member_and_another_runs_anchor(tmp_path):
    first, second, l3_manifest = l3_chain()
    l2_incident, l2_manifest = l2_run(1)
    second = merged(second, l2_incident) | {"related_incident_ids": [I1]}
    report = evaluate_cli(tmp_path, [first, second], [l3_manifest, l2_manifest])
    rows = by_manifest(report)
    linked, shared = rows["0.json"], rows["1.json"]
    assert linked["status"] == shared["status"] == "EVALUATED"
    assert linked["diagnostics"][0] == "LINKED_INCIDENTS"
    assert "SHARED_INCIDENT" in linked["diagnostics"] and "SHARED_INCIDENT" in shared["diagnostics"]
    assert linked["expected_edge_coverage"]["numerator"] == 30
    (excluded,) = linked["edges_attributed_to_other_runs"]
    assert excluded["incident_id"] == I2
    assert excluded["justified_by"][0]["manifest"]["name"] == "1.json"
    assert linked["edge_precision"]["value"] == 1.0
    assert shared["incident"]["incident_id"] == I2
    assert shared["edge_precision"]["excluded_edges"] == 15
    assert shared["edge_precision"]["value"] == 1.0
    text = (tmp_path / "report.md").read_text()
    assert f"Edges of {I2}, each counted once across its runs:" in text


# --- §4 recall: a member may fail to verify X ONLY for placeholder or unknown timing ---


def l1_members():
    """SYNTHETIC: real Evidence for the L1 chain; the successor's rows start as I1's."""
    from nexus_contracts import Incident

    incident, successor, manifest = l1_chain()
    tmp = Path(__import__("tempfile").mkdtemp())
    (tmp / "m.json").write_text(json.dumps(manifest))
    (run,) = load_runs([tmp / "m.json"])
    first = Incident.model_validate(incident)
    second = Incident.model_validate(successor)
    evidence = [Evidence(first), Evidence(second)]
    rows = [match_processes(run, e) for e in evidence]
    return run, [first, second], evidence, rows


def generic_unverifiable(row):
    return {k: v for k, v in row.items() if k not in ("process_instance_id", "parent_pid_conflict")} | {
        "classification": "UNVERIFIABLE",
        "reason": "Candidate is a placeholder, lacks positive timing, or has conflicting ancestry observations.",
    }


@pytest.mark.parametrize(
    "causes",
    [{"conflicting_ancestry"}, {"disputed_by_audit"}, {"placeholder", "conflicting_ancestry"}, None],
)
def test_member_unverifiable_for_a_contradiction_blocks_the_step(causes):
    run, incidents, evidence, rows = l1_members()
    cat = next(i for i, r in enumerate(rows[1]) if r["binary"] == "/usr/bin/cat")
    rows[1][cat] = generic_unverifiable(rows[1][cat])
    assert not evidence[1].conflicted_processes          # the member's own audit is clean
    member_causes = [{}, {} if causes is None else {rows[1][cat]["manifest_step"]: causes}]
    combined = combine_processes(
        run, list(zip(incidents, evidence, rows, strict=True)), set(), member_causes
    )
    step = combined[cat]
    assert step["classification"] == "UNVERIFIABLE"
    assert step["reason_code"] == "CROSS_INCIDENT_CONFLICT"


@pytest.mark.parametrize("causes", [{"placeholder"}, {"unknown_timing"}, {"placeholder", "unknown_timing"}])
def test_member_unverifiable_only_for_placeholder_or_unknown_timing_is_accepted(causes):
    run, incidents, evidence, rows = l1_members()
    cat = next(i for i, r in enumerate(rows[1]) if r["binary"] == "/usr/bin/cat")
    rows[1][cat] = generic_unverifiable(rows[1][cat])
    member_causes = [{}, {rows[1][cat]["manifest_step"]: causes}]
    combined = combine_processes(
        run, list(zip(incidents, evidence, rows, strict=True)), set(), member_causes
    )
    assert combined[cat]["classification"] == "VERIFIED"
    assert combined[cat]["process_instance_id"] == "linux-vm-01:exec-cat01"


def cat_node(incident):
    return next(n for n in incident["process_nodes"] if n["process_instance_id"].endswith("cat01"))


def test_placeholder_in_successor_still_verifies_end_to_end(tmp_path):
    incident, successor, manifest = l1_chain()
    cat_node(successor)["placeholder"] = True
    row = evaluate_cli(tmp_path, [incident, successor], manifest)
    assert "LINKED_INCIDENTS" in row["diagnostics"]
    step = next(p for p in row["processes"] if p["binary"] == "/usr/bin/cat")
    assert step["classification"] == "VERIFIED"
    assert [m["classification"] for m in step["member_classifications"]] == ["VERIFIED", "UNVERIFIABLE"]


def test_unknown_timing_in_successor_still_verifies_end_to_end(tmp_path):
    incident, successor, manifest = l1_chain()
    node = cat_node(successor)
    node.pop("start_time_utc"), node.pop("end_time_utc")
    gone = {e["event_id"] for e in successor["evidence"] if e["event"]["process_instance_id"] == node["process_instance_id"]}
    successor["evidence"] = [e for e in successor["evidence"] if e["event_id"] not in gone]
    row = evaluate_cli(tmp_path, [incident, successor], manifest)
    assert "LINKED_INCIDENTS" in row["diagnostics"]
    step = next(p for p in row["processes"] if p["binary"] == "/usr/bin/cat")
    assert step["classification"] == "VERIFIED"
    assert [m["classification"] for m in step["member_classifications"]] == ["VERIFIED", "UNVERIFIABLE"]


def test_conflicting_parent_pids_in_successor_block_the_step_end_to_end(tmp_path):
    incident, successor, manifest = l1_chain()
    extra = deepcopy(next(e for e in successor["evidence"] if e["event"]["event_type"] == "file_access"))
    extra["event_id"] = extra["event"]["event_id"] = "linux-vm-01:evt-0000000000aa"
    extra["role"] = "context"
    extra["event"] |= {
        "timestamp_utc": "2026-11-15T10:30:02.050Z",
        "file": {"path": "/tmp/other", "operation": "read"},
        "ppid": 9999,
    }
    successor["evidence"].append(extra)
    row = evaluate_cli(tmp_path, [incident, successor], manifest)
    assert "LINKED_INCIDENTS" in row["diagnostics"]
    step = next(p for p in row["processes"] if p["binary"] == "/usr/bin/cat")
    assert step["classification"] == "UNVERIFIABLE"
    assert step["reason_code"] == "CROSS_INCIDENT_CONFLICT"


# --- Placeholder identity (PENDING ANAS: stricter than design §2.2) ---


def linked_cat_step(tmp_path, **change):
    incident, successor, manifest = l1_chain()
    cat_node(successor).update(change)
    row = evaluate_cli(tmp_path, [incident, successor], manifest)
    assert "LINKED_INCIDENTS" in row["diagnostics"]
    return row, next(p for p in row["processes"] if p["binary"] == "/usr/bin/cat")


@pytest.mark.parametrize(
    "change,field",
    [
        ({"placeholder": True, "pid": 7777}, "pid"),
        ({"placeholder": True, "binary": "/usr/bin/tac"}, "binary"),
    ],
)
def test_placeholder_with_a_different_known_pid_or_executable_is_a_conflict(tmp_path, change, field):
    row, step = linked_cat_step(tmp_path, **change)
    assert step["classification"] == "UNVERIFIABLE"
    assert step["reason_code"] == "CROSS_INCIDENT_CONFLICT"
    assert "CONFLICTING_LINKED_REPRESENTATION" in row["diagnostics"]
    (conflict,) = row["cross_incident_conflicts"]
    assert (conflict["kind"], conflict["fields"]) == ("process", [field])


@pytest.mark.parametrize(
    "change",
    [
        {"placeholder": True, "pid": 0},                       # Core's "PID unknown"
        {"placeholder": True, "binary": "<unknown>"},          # Core's "executable unknown"
        {"placeholder": True, "pid": 0, "binary": "<unknown>"},
        {"placeholder": True},                                 # same identity, weaker representation
        {"placeholder": True, "parent_process_instance_id": "linux-vm-01:elsewhere"},
    ],
)
def test_placeholder_with_missing_or_equal_identity_is_not_a_conflict(tmp_path, change):
    row, step = linked_cat_step(tmp_path, **change)
    assert step["classification"] == "VERIFIED"
    assert "cross_incident_conflicts" not in row
    assert "CONFLICTING_LINKED_REPRESENTATION" not in row["diagnostics"]


def test_two_placeholders_with_different_pids_conflict():
    from nexus_contracts import Incident
    from nexus_eval.linked import cross_conflicts

    incident, successor, _ = l1_chain()
    cat_node(incident).update(placeholder=True, pid=1111)
    cat_node(successor).update(placeholder=True, pid=2222)
    result = cross_conflicts([Incident.model_validate(incident), Incident.model_validate(successor)])
    assert result["processes"] == {"linux-vm-01:exec-cat01"}
    assert [e["fields"] for e in result["entries"]] == [["pid"]]


# --- Controls without a test before commit 5 (design §4, §6, §7, §9) ---


def test_socket_present_in_both_members_counts_once(tmp_path):
    """§4 control 4: I2 repeats port 15 (exact copy, same event_id) and adds 16-29. (A4a
    refuses a 16th connect as a suppressed repeat, so each member has 15.)"""
    first = l3_incident(range(1, 16), I1)
    second = l3_incident(range(15, 30), I2, related=[I1])
    row = evaluate_cli(tmp_path, [first, second], l3_chain()[2])
    assert row["status"] == "EVALUATED" and "LINKED_INCIDENTS" in row["diagnostics"]
    assert row["expected_edge_coverage"]["numerator"] == 29  # not 30: port 15 counted once
    p = row["edge_precision"]
    assert (p["numerator"], p["denominator"]) == (29, 29)  # the shared claim once
    assert [m["expected_edge_coverage"]["numerator"] for m in row["member_metrics"]] == [15, 15]


# --- Review item 2: a member that disputes a claim withholds combined credit ---

PORT15 = ":9114/TCP"  # the observation both members of the L3 chain hold (see above)


def port15_chain(cite_start=False, shift_first_seen=False):
    """SYNTHETIC: the L3 chain sharing port 15. `cite_start`: in I2 only, the port-15
    edge cites the scanner's process_start, so I2's own audit cannot support it.
    `shift_first_seen`: in I2 only, the port-15 connection record is 1 s later."""
    first = l3_incident(range(1, 16), I1)
    second = l3_incident(range(15, 30), I2, related=[I1])
    if cite_start:
        edge = next(r for r in second["relationships"] if r["to"].endswith(PORT15))
        edge["evidence_event_ids"] = [
            next(e["event"]["event_id"] for e in second["evidence"]
                 if e["event"]["event_type"] == "process_start")
        ]
    if shift_first_seen:
        conn = next(c for c in second["connections"] if c["dst_port"] == 9114)
        t = conn["first_seen_utc"]
        conn["first_seen_utc"] = t[:17] + f"{int(t[17:19]) + 1:02d}" + t[19:]
    return first, second


def port15_claim(row):
    return next(e for e in row["relationships"] if e["to"].endswith(PORT15))


@pytest.mark.parametrize("order", ["I1,I2", "I2,I1"])
def test_member_whose_own_audit_disputes_a_claim_withholds_combined_credit(tmp_path, order):
    """Review item 2 regression: I1 verifies the port-15 claim; I2's copy of the edge
    fails I2's own audit (its evidence is a process_start), so I2 disputes it."""
    first, second = port15_chain(cite_start=True)
    supplied = [first, second] if order == "I1,I2" else [second, first]
    row = evaluate_cli(tmp_path, supplied, l3_chain()[2])
    claim = port15_claim(row)
    members = {m["incident_id"]: m["classification"] for m in claim["member_rows"]}
    assert members == {I1: C, I2: U}
    assert claim["classification"] == U
    assert claim["reason_code"] == "MEMBER_DISPUTES_CLAIM"
    p = row["edge_precision"]
    assert (p["numerator"], p["unverifiable"], p["denominator"]) == (28, 1, 29)
    assert row["expected_edge_coverage"]["numerator"] == 28  # port 15 earns no coverage


def test_conflicting_copies_of_the_shared_socket_stay_a_cross_conflict(tmp_path):
    """Control: I2's copy of the port-15 connection differs, which the existing
    cross-member check already catches (CROSS_INCIDENT_CONFLICT), unchanged."""
    first, second = port15_chain(shift_first_seen=True)
    row = evaluate_cli(tmp_path, [first, second], l3_chain()[2])
    claim = port15_claim(row)
    assert claim["classification"] == U
    assert claim["reason_code"] == "CROSS_INCIDENT_CONFLICT"
    assert row["edge_precision"]["numerator"] == 28


def test_correct_plus_missing_evidence_stays_correct():
    """Control (§4 'unverifiable is not a contradiction'): missing evidence in one member
    lets the other member's correct verdict stand."""
    from nexus_eval.linked import combine_claims

    a = claim_rows([("CONNECTED_TO", "p", "net:10.0.0.1:1/TCP", C, [5])])
    b = claim_rows([("CONNECTED_TO", "p", "net:10.0.0.1:1/TCP", U, [])])
    b[0]["reason"] = "No usable network event locates the reported connection in time."
    (row,) = combine_claims([(FakeIncident("I1"), a), (FakeIncident("I2"), b)])
    assert row["classification"] == C and "reason_code" not in row


def unverifiable_reasons():
    """Every UNVERIFIABLE edge reason compare.py can produce (dynamic suffix elided)."""
    import re

    from nexus_eval import compare

    source = Path(compare.__file__).read_text()
    constant = getattr(compare, "SOCKET_FIELDS_MISSING", None)
    if constant is not None:  # the message is built from the shared constant
        source = source.replace("{SOCKET_FIELDS_MISSING}", constant)
    found = re.findall(r'verdict\(\s*UNVERIFIABLE,\s*(f?)"([^"]+)"', source)
    return sorted({text.split("{")[0] if fmt else text for fmt, text in found})


def test_reason_list_is_explicit_and_complete():
    """Every edge reason is classified on purpose: the missing-evidence ones are listed
    by exact text; every other reason in compare.py is a dispute."""
    from nexus_eval.linked import MISSING_EVIDENCE_REASONS, SOCKET_FIELDS_MISSING

    reasons = unverifiable_reasons()
    listed = set(MISSING_EVIDENCE_REASONS) | {SOCKET_FIELDS_MISSING + ": "}
    assert listed <= set(reasons) | {SOCKET_FIELDS_MISSING + ": "}
    assert len(reasons) == 18 and len(listed) == 8
    disputed = [r for r in reasons if r not in listed]
    assert len(disputed) == 10
    for text in ("lifetime", "first-seen", "wait bound", "Multiple", "malformed", "Several"):
        assert any(text in r for r in disputed)


@pytest.mark.parametrize("reason", unverifiable_reasons() + ["synthetic", ""])
def test_only_listed_missing_evidence_reasons_let_a_correct_verdict_stand(reason):
    from nexus_eval.linked import MISSING_EVIDENCE_REASONS, SOCKET_FIELDS_MISSING, combine_claims

    a = claim_rows([("CONNECTED_TO", "p", "net:10.0.0.1:1/TCP", C, [5])])
    b = claim_rows([("CONNECTED_TO", "p", "net:10.0.0.1:1/TCP", U, [])])
    b[0]["reason"] = reason + ("dst_port." if reason == SOCKET_FIELDS_MISSING + ": " else "")
    missing = reason in MISSING_EVIDENCE_REASONS or reason == SOCKET_FIELDS_MISSING + ": "
    for order in ([(FakeIncident("I1"), a), (FakeIncident("I2"), b)],
                  [(FakeIncident("I2"), b), (FakeIncident("I1"), a)]):
        (row,) = combine_claims(order)
        assert row["classification"] == (C if missing else U)
        assert row.get("reason_code") == (None if missing else "MEMBER_DISPUTES_CLAIM")


def test_unverifiable_row_without_a_reason_is_a_dispute():
    from nexus_eval.linked import combine_claims

    a = claim_rows([("CONNECTED_TO", "p", "net:10.0.0.1:1/TCP", C, [5])])
    b = claim_rows([("CONNECTED_TO", "p", "net:10.0.0.1:1/TCP", U, [])])
    del b[0]["reason"]
    (row,) = combine_claims([(FakeIncident("I1"), a), (FakeIncident("I2"), b)])
    assert row["classification"] == U and row["reason_code"] == "MEMBER_DISPUTES_CLAIM"


def test_member_audit_dispute_without_a_contradicting_reason():
    """The member's own audit disputes the edge although its reason is missing evidence."""
    from nexus_eval.linked import combine_claims

    a = claim_rows([("CONNECTED_TO", "p", "net:10.0.0.1:1/TCP", C, [5])])
    b = claim_rows([("CONNECTED_TO", "p", "net:10.0.0.1:1/TCP", U, [])])
    b[0]["reason"] = "No usable network event locates the reported connection in time."
    members = [(FakeIncident("I1"), a), (FakeIncident("I2"), b)]
    (row,) = combine_claims(members, {"I1": set(), "I2": {0}})
    assert row["classification"] == U and row["reason_code"] == "MEMBER_DISPUTES_CLAIM"
    (row,) = combine_claims(members, {"I1": set(), "I2": set()})
    assert row["classification"] == C


def finding(code, location="relationships/3"):
    return {"code": code, "location": location, "detail": "synthetic"}


@pytest.mark.parametrize(
    "findings,disputed",
    [
        ([finding("UNKNOWN_EVIDENCE_ID")], set()),                  # support held elsewhere
        ([finding("RELATIONSHIP_PROCESS_MISSING")], set()),
        ([finding("IRRELEVANT_RELATIONSHIP_EVIDENCE")], {3}),
        ([finding("RELATIONSHIP_IDENTITY_CONFLICT")], {3}),
        ([finding("NETWORK_EVENT_PROCESS_LIFETIME_CONFLICT")], {3}),
        ([finding("MISSING_UNCERTAINTY_GAP")], {3}),
        ([finding("SOME_FUTURE_CODE")], {3}),                       # unknown: a dispute
        ([finding("UNKNOWN_EVIDENCE_ID"), finding("OVERSTATED_EDGE_BASIS")], {3}),
        ([finding("IRRELEVANT_RELATIONSHIP_EVIDENCE", "evidence/3")], set()),  # not an edge
    ],
)
def test_only_listed_audit_findings_mean_missing_evidence(findings, disputed):
    from nexus_eval.linked import audit_disputes

    assert audit_disputes({"findings": findings}) == disputed


def test_successor_edge_citing_an_event_held_by_its_predecessor_is_not_a_dispute(tmp_path):
    """Control: the successor dropped cat's events (as in the unknown-timing test), so its
    file edge cites an event only the predecessor holds (UNKNOWN_EVIDENCE_ID). That is
    missing evidence: the claim stays correct, as before."""
    incident, successor, manifest = l1_chain()
    node = cat_node(successor)
    successor["evidence"] = [
        e for e in successor["evidence"]
        if e["event"]["process_instance_id"] != node["process_instance_id"]
    ]
    row = evaluate_cli(tmp_path, [incident, successor], manifest)
    edge = next(e for e in row["relationships"] if e["type"] == "ACCESSED_FILE")
    assert [m["classification"] for m in edge["member_rows"]] == [C, U]
    assert edge["classification"] == C and "reason_code" not in edge


def test_shared_edge_disputed_for_run_a_stays_in_its_denominator():
    """Review item 2, shared_edges: A's row disputes the edge (a contradiction), B has it
    correct: the edge stays in A's denominator."""
    edges = {0: rows([U]), 1: rows([C])}
    edges[0][0]["reason"] = "Reported network timing exceeds the source process's recorded wait bound."
    kept, excluded, _ = shared_edges(0, [0, 1], edges, [FakeRun("A"), FakeRun("B")])
    assert [r["classification"] for r in kept] == [U] and not excluded
    assert precision(deepcopy(kept))["denominator"] == 1


def test_shared_edge_failing_the_incident_audit_stays_in_a_denominator():
    edges = {0: rows([U]), 1: rows([C])}
    runs = [FakeRun("A"), FakeRun("B")]
    kept, excluded, _ = shared_edges(0, [0, 1], edges, runs, audit_disputed={1})
    assert len(kept) == 1 and not excluded
    kept, excluded, _ = shared_edges(0, [0, 1], edges, runs, audit_disputed=set())
    assert not kept and len(excluded) == 1  # control: no dispute, missing evidence


def test_linked_successor_anchoring_a_different_run_is_not_merged(tmp_path):
    """§4 control 5: I2 links to I1 but anchors only an L2 run; each run is scored alone."""
    first, _, l3_manifest = l3_chain()
    other, l2_manifest = l2_run(1)
    other = other | {"incident_id": I2, "related_incident_ids": [I1]}
    rows = by_manifest(evaluate_cli(tmp_path, [first, other], [l3_manifest, l2_manifest]))
    l3_row, l2_row = rows["0.json"], rows["1.json"]
    assert l3_row["status"] == l2_row["status"] == "EVALUATED"
    assert "LINKED_INCIDENTS" not in l3_row["diagnostics"] + l2_row["diagnostics"]
    assert (l3_row["incident"]["incident_id"], l2_row["incident"]["incident_id"]) == (I1, I2)
    assert l3_row["expected_edge_coverage"]["numerator"] == 15


def test_root_is_unchanged_by_order_and_by_an_earliest_successor_match(tmp_path):
    """§4 control 9 (second half): the successor's matched_at_utc made the earliest."""
    incident, successor, manifest = l1_chain()
    successor["root_process_instance_id"] = "linux-vm-01:exec-bash01"
    successor["rule_matches"][0]["matched_at_utc"] = "2026-11-15T10:30:06.000Z"
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    a = evaluate_cli(tmp_path / "a", [incident, successor], manifest)
    b = evaluate_cli(tmp_path / "b", [successor, incident], manifest)
    for row in (a, b):
        assert row["root"]["classification"] == "MIXED"
        assert [(r["incident_id"], r["classification"]) for r in row["member_roots"]] == [
            (incident["incident_id"], "CORRECT"),
            (successor["incident_id"], "INCORRECT"),
        ]


def test_non_anchoring_linked_incident_with_a_wrong_root_leaves_the_root(tmp_path):
    """§4 control 10: a middle incident (an L2 incident, wrong root) is not consulted."""
    incident, successor, manifest = l1_chain()
    middle, _ = l2_run(5)
    middle["incident_id"] = f"{ENDPOINT}:INC-mid"
    middle["related_incident_ids"] = [incident["incident_id"]]
    successor["related_incident_ids"] = [middle["incident_id"]]
    row = evaluate_cli(tmp_path, [incident, middle, successor], manifest)
    assert [m["incident_id"] for m in row["linked_non_anchoring_incidents"]] == [middle["incident_id"]]
    assert row["root"]["classification"] == "CORRECT"
    assert len(row["member_roots"]) == 2


def test_anchors_with_an_unsupplied_predecessor_and_an_unrelated_incident_stay_ambiguous(tmp_path):
    """§7: one incident names a predecessor that was not supplied, the other is unrelated.
    Every metric is N/A."""
    first, second, manifest = l3_chain()
    second["related_incident_ids"] = [f"{ENDPOINT}:INC-not-supplied"]
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert row["status"] == "AMBIGUOUS_INCIDENT"
    assert row["process_recall"]["value"] is None
    assert row["expected_edge_coverage"]["value"] is None
    assert row["edge_precision"]["denominator"] == 0
    assert row["verified_correct_with_passing_edge_audit"] is None


def test_renormalized_copy_with_equal_content_is_neither_a_conflict_nor_counted_twice(tmp_path):
    """§9 re-normalization: same key and content under a new event_id."""
    first, second, manifest = l3_chain()
    connect = next(i for i in first["evidence"] if i["event"]["event_type"] == "network_connect")
    second["evidence"].append(renormalized(connect))
    row = evaluate_cli(tmp_path, [first, second], manifest)
    assert "CONFLICTING_LINKED_REPRESENTATION" not in row["diagnostics"]
    assert "cross_incident_conflicts" not in row
    assert row["expected_edge_coverage"]["numerator"] == 30
    assert row["edge_precision"]["denominator"] == 30


def test_duplicate_rule_match_anchors_only_its_own_run(tmp_path):
    """§5 control 2 (and §6 control 10 in one incident): a second rule match with the same
    detection key anchors R1 again, never a second manifest."""
    incident, m1 = l2_run(1)
    incident["rule_matches"].append(deepcopy(incident["rule_matches"][0]))
    _, m2 = l2_run(2)
    rows = by_manifest(evaluate_cli(tmp_path, incident, [m1, m2]))
    assert rows["0.json"]["status"] == "EVALUATED"
    assert "SHARED_INCIDENT" not in rows["0.json"]["diagnostics"]
    assert rows["1.json"]["status"] in ("MISSING_INCIDENT", "UNASSOCIATED")
