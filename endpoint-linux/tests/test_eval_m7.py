"""M7 linked/shared-incident evaluation. Every input here is SYNTHETIC: canonical
contract fixtures and the M8 test builders, mutated in memory. No lab or live data."""

import json
from copy import deepcopy
from pathlib import Path

import pytest
from nexus_eval.compare import rule_anchors, run_supported
from nexus_eval.evidence import Evidence
from nexus_eval.inputs import load_incidents, load_runs
from test_eval_m8 import fixture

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
