"""M7 case C (design §6): context-only runs from Core suppression records.

Every input here is SYNTHETIC: incidents built by the real A4a builder from synthetic
events, then edited in memory, and hand-written suppression records. Core's recorder
does not exist yet, so no record here came from Core.
"""

import json
from copy import deepcopy

import pytest
from nexus_eval.__main__ import main
from test_eval_m7 import ENDPOINT, by_manifest, l2_run
from test_eval_m8 import stamp

RULE = "NX-LIN-003"


def as_context(incident):
    """SYNTHETIC: the run's events and nodes, its rule match dropped, every item context."""
    part = deepcopy(incident)
    for item in part["evidence"]:
        item["role"] = "context"
    part["rule_matches"] = []
    return part


def with_context(host, *others, version=1):
    """SYNTHETIC: `host` with each other run's events added as context (§6 shape)."""
    result = deepcopy(host)
    for other in others:
        for name in ("process_nodes", "relationships", "evidence", "connections"):
            result[name] = result[name] + deepcopy(as_context(other)[name])
    result["incident_version"] = version
    return result


def bound(incident):
    events = {item["event"]["event_type"]: item["event"] for item in incident["evidence"]}
    return {"bin": events["process_start"], "net": events["network_connect"]}


def record(incident, host, occurrence="occ-1", version=1, **changes):
    """SYNTHETIC suppression record for `incident`'s run, placed in `host`."""
    events = bound(incident)
    value = {
        "record_format_version": "1.0",
        "occurrence_id": occurrence,
        "producer": {"synthetic": True},
        "endpoint_id": ENDPOINT,
        "os": "linux",
        "rule_id": RULE,
        "rule_version": "1.0",
        "root_process_instance_id": host["root_process_instance_id"],
        "trigger_event_id": events["net"]["event_id"],
        "matched_at_utc": events["net"]["timestamp_utc"],
        "bindings": {step: event["event_id"] for step, event in events.items()},
        "bound_events": events,
        "disposition": "added_as_context",
        "incident_id": host["incident_id"],
        "incident_version": version,
    }
    return value | changes


def summary(records, failures=0):
    return {"kind": "summary", "records": records, "recording_failures": failures}


def compare(tmp_path, incidents, manifests, lines=None, expected_exit=0):
    """Run the real CLI; `lines` (JSON objects or raw strings) becomes the record file."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    inc = tmp_path / "incidents.json"
    inc.write_text(json.dumps(incidents))
    directory = tmp_path / "manifests"
    directory.mkdir()
    for index, item in enumerate(manifests):
        (directory / f"{index}.json").write_text(json.dumps(item))
    md, data = tmp_path / "report.md", tmp_path / "report.json"
    args = ["compare", "--incidents", str(inc), "--manifests", str(directory)]
    if lines is not None:
        path = tmp_path / "records.jsonl"
        path.write_text(
            "".join((line if isinstance(line, str) else json.dumps(line)) + "\n" for line in lines)
        )
        args += ["--suppression-records", str(path)]
    args += ["--out", str(md), "--json-out", str(data), "--provenance", "synthetic"]
    assert main(args) == expected_exit
    if expected_exit:
        return None
    return json.loads(data.read_text()) | {"markdown": md.read_text()}


@pytest.fixture
def case():
    """R1 detected in I1; R2's start and connect sit in I1 as context only."""
    first, m1 = l2_run(1)
    second, m2 = l2_run(2)
    host = with_context(first, second)
    return host, second, m1, m2


def runs(report):
    rows = by_manifest(report)
    return rows["0.json"], rows["1.json"]


def test_record_makes_the_repeat_context_only_and_leaves_the_detected_run_unchanged(tmp_path, case):
    host, second, m1, m2 = case
    plain = runs(compare(tmp_path / "a", [host], [m1, m2]))
    report = compare(tmp_path / "b", [host], [m1, m2], [record(second, host), summary(1)])
    r1, r2 = runs(report)
    assert r1 == plain[0]  # records never change an anchored run
    assert r2["status"] == r2["association"] == "CONTEXT_ONLY"
    assert r2["detection_credit"] is False
    assert r2["context_incident"]["incident_id"] == host["incident_id"]
    assert r2["context_records"] == 1
    assert r2["diagnostics"] == ["RUN_REPRESENTED_AS_CONTEXT"]
    assert r2["root"]["reason_code"] == "CONTEXT_ONLY_RUN"
    assert r2["process_recall"]["value"] is None
    assert r2["context_tie"] == [
        {"occurrence_id": "occ-1", "checked_version": 1, "context_steps": ["bin", "net"], "reused_matched_steps": []}
    ]
    assert report["status"] == "COMPLETED_WITH_CONTEXT_ONLY_RUNS"
    assert report["suppression_record_input"] | {"sha256": "-"} == {
        "name": "records.jsonl", "sha256": "-", "record_lines": 1, "occurrences": 1,
        "records_file_complete": True, "recording_failures": 0,
    }
    rates = report["detection_rates"]["session"]
    strict = rates["detection_rate_context_only_counted_as_not_detected"]
    excluded = rates["detection_rate_context_only_excluded"]
    assert (strict["numerator"], strict["denominator"]) == (1, 2)
    assert strict["label"] == "recommended official (pending team confirmation)"
    assert (excluded["numerator"], excluded["denominator"]) == (1, 1)
    assert rates["status_counts"] == {"CONTEXT_ONLY": 1, "EVALUATED": 1}
    assert "context-only counted as not detected (recommended official (pending team confirmation))" in report["markdown"]
    assert "Represented only as context in" in report["markdown"]


def test_without_records_the_repeat_keeps_todays_status_and_is_flagged(tmp_path, case):
    """Control 6."""
    host, _, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2])
    _, r2 = runs(report)
    assert r2["status"] == "UNASSOCIATED"
    assert r2["diagnostics"] == ["INSUFFICIENT_RUN_ASSOCIATION", "POSSIBLE_CONTEXT_REPEAT"]
    assert r2["possible_context_repeat_reason"] == "RECORDS_NOT_SUPPLIED"
    assert "suppression_record_input" not in report
    assert "Suppression records — not supplied." in report["markdown"]
    session = report["detection_rates"]["session"]
    assert session["possible_context_repeat_runs"] == 1
    assert session["detection_rate_context_only_excluded"]["denominator"] == 2


@pytest.mark.parametrize(
    "lines,reason",
    [
        ([summary(0)], "NO_SUPPRESSION_RECORD"),                     # control 1
        ([summary(0, failures=1)], "RECORDS_INCOMPLETE"),            # control 18
        ([], "RECORDS_INCOMPLETE"),                                  # control 18, no summary
        ([summary(1)], "RECORDS_INCOMPLETE"),                        # count does not match
        ([summary(0), summary(0)], "RECORDS_INCOMPLETE"),
    ],
)
def test_absence_of_records_is_trusted_only_in_a_complete_file(tmp_path, case, lines, reason):
    host, _, m1, m2 = case
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == reason


def test_present_records_in_an_incomplete_file_stay_usable(tmp_path, case):
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host)])
    assert runs(report)[1]["status"] == "CONTEXT_ONLY"
    assert report["suppression_record_input"]["records_file_complete"] is False
    assert "INCOMPLETE" in report["markdown"]


def test_record_for_another_rule_or_endpoint_is_no_record(tmp_path, case):
    host, second, m1, m2 = case
    other = record(second, host, rule_id="NX-LIN-001")
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [other, summary(1)]))
    assert r2["possible_context_repeat_reason"] == "NO_SUPPRESSION_RECORD"


@pytest.mark.parametrize("disposition", ["truncated", "refused", "promoted"])
def test_record_not_added_as_context_never_ties(tmp_path, case, disposition):
    """Control 5 (truncated, refused); promoted is the capacity path."""
    host, second, m1, m2 = case
    lines = [record(second, host, disposition=disposition), summary(1)]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_IN_INCIDENT"


def test_record_whose_events_are_absent_from_the_incident(tmp_path, case):
    """Control 5 vs rev 5: when the named version is supplied and lacks the events, rev 5's
    rule gives RECORD_VERSION_LACKS_EVIDENCE (control 5, written in rev 4, says
    RECORD_NOT_IN_INCIDENT; noted in the PR notes). An unsupplied incident gives
    RECORD_NOT_IN_INCIDENT."""
    from nexus_eval.context import NOT_IN_INCIDENT, VERSION_LACKS_EVIDENCE, place
    from nexus_eval.inputs import load_incidents
    from nexus_eval.records import SuppressionRecord

    _, second, m1, m2 = case
    first, _ = l2_run(1)
    path = tmp_path / "one.json"
    path.write_text(json.dumps([first]))
    _, groups = load_incidents(path)
    value = SuppressionRecord.model_validate(json.loads(json.dumps(record(second, first))))
    assert place(value, groups).level == VERSION_LACKS_EVIDENCE
    assert place(value, {}).level == NOT_IN_INCIDENT
    report = compare(tmp_path / "cli", [first], [m1, m2], [record(second, first), summary(1)])
    r2 = runs(report)[1]
    assert r2["status"] == "MISSING_INCIDENT"            # R2 has no node or event in I1
    assert "possible_context_repeat_reason" not in r2    # no context of R2 anywhere


def test_record_reusing_another_runs_matched_start_does_not_tie(tmp_path, case):
    """§6 C2/C3 (rev 5): a reused matched event is valid in C2, but R1's start plus R2's
    connect is not one process, so the L2 witness check fails: RECORD_NOT_TIED."""
    host, second, m1, m2 = case
    first, _ = l2_run(1)
    value = record(second, host)
    value["bindings"]["bin"] = bound(first)["bin"]["event_id"]
    value["bound_events"]["bin"] = bound(first)["bin"]
    r1, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"
    assert r1["status"] == "EVALUATED" and "own_repeat_records" not in r1


def test_record_naming_a_version_that_lacks_the_events(tmp_path, case):
    """Control 19: v1 is supplied and lacks R2's events; v2 holds them."""
    host, second, m1, m2 = case
    first, _ = l2_run(1)
    later = with_context(first, second, version=2)
    lines = [record(second, later, version=1), summary(1)]
    _, r2 = runs(compare(tmp_path, [first, later], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_VERSION_LACKS_EVIDENCE"


def test_record_naming_an_unsupplied_version_is_checked_on_a_later_one(tmp_path, case):
    host, second, m1, m2 = case
    later = deepcopy(host) | {"incident_version": 2}
    lines = [record(second, host, version=1), summary(1)]
    _, r2 = runs(compare(tmp_path, [later], [m1, m2], lines))
    assert r2["status"] == "CONTEXT_ONLY"
    assert r2["context_tie"][0]["checked_version"] == 2


def test_record_with_only_pid_and_executable_is_not_tied(tmp_path, case):
    """Control 4: R2's manifest tuple no longer matches the bound connect."""
    host, second, m1, m2 = case
    m2 = deepcopy(m2)
    m2["steps"][1]["src_port"] += 1
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [record(second, host), summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"


def test_record_binding_a_start_outside_lab_bin_is_not_tied(tmp_path):
    """Control 2: hand-built record; the bin predicate fails on the bound start."""
    first, m1 = l2_run(1)
    second, m2 = l2_run(2)
    for item in second["evidence"]:
        item["event"]["binary"] = "/tmp/lab-test"
    for node in second["process_nodes"]:
        node["binary"] = "/tmp/lab-test"
    m2 = deepcopy(m2)
    m2["steps"][0]["binary"] = "/tmp/lab-test"
    host = with_context(first, second)
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [record(second, host), summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"


def test_furthest_reason_wins_when_records_fail_at_different_conditions(tmp_path, case):
    """Provisional reason rule (decision 6): NOT_TIED is further than NOT_IN_INCIDENT."""
    host, second, m1, m2 = case
    m2 = deepcopy(m2)
    m2["steps"][1]["src_port"] += 1
    lines = [
        record(second, host, "occ-1", disposition="truncated"),
        record(second, host, "occ-2"),
        summary(2),
    ]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"
    assert r2["status"] == "UNASSOCIATED"


def test_several_compatible_records_tie_one_run(tmp_path, case):
    """Control 15."""
    host, second, m1, m2 = case
    lines = [record(second, host, f"occ-{n}") for n in range(3)] + [summary(3)]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["status"] == "CONTEXT_ONLY"
    assert r2["context_records"] == 3
    assert [r["occurrence_id"] for r in r2["suppression_records"]] == ["occ-0", "occ-1", "occ-2"]


def test_identical_retry_counts_once_and_conflicting_retry_is_an_input_error(tmp_path, case):
    """Control 16."""
    host, second, m1, m2 = case
    again = record(second, host)
    report = compare(tmp_path / "a", [host], [m1, m2], [again, again, summary(2)])
    assert runs(report)[1]["context_records"] == 1
    assert report["suppression_record_input"]["occurrences"] == 1
    assert report["suppression_record_input"]["record_lines"] == 2
    changed = record(second, host, producer={"synthetic": "other"})
    compare(tmp_path / "b", [host], [m1, m2], [again, changed, summary(2)], expected_exit=2)


def test_records_placing_the_run_in_two_incidents_are_ambiguous(tmp_path, case):
    """Control 8: MULTIPLE_CONTEXT_REPRESENTATIONS."""
    host, second, m1, m2 = case
    third, _ = l2_run(3)
    elsewhere = with_context(third, second)
    lines = [record(second, host, "occ-1"), record(second, elsewhere, "occ-2"), summary(2)]
    _, r2 = runs(compare(tmp_path, [host, elsewhere], [m1, m2], lines))
    assert r2["status"] == "AMBIGUOUS_INCIDENT"
    assert r2["association"] == "AMBIGUOUS"
    assert "MULTIPLE_CONTEXT_REPRESENTATIONS" in r2["diagnostics"]
    assert len(r2["suppression_records"]) == 2


def test_record_tying_two_unanchored_runs_is_ambiguous_for_both(tmp_path, case):
    """Control 8: CONTEXT_RECORD_TIES_MULTIPLE_RUNS (two manifests for one run)."""
    host, second, m1, m2 = case
    twin = deepcopy(m2) | {"start_utc": stamp(39.999)}  # distinct bounds, same observations
    report = compare(tmp_path, [host], [m1, m2, twin], [record(second, host), summary(1)])
    rows = by_manifest(report)
    for name in ("1.json", "2.json"):
        assert rows[name]["status"] == "AMBIGUOUS_INCIDENT"
        assert "CONTEXT_RECORD_TIES_MULTIPLE_RUNS" in rows[name]["diagnostics"]
    assert report["status"] == "COMPLETED_WITH_UNRESOLVED_RUNS"


def test_record_of_only_reused_matched_events_ties_nothing(tmp_path, case):
    """Control 17: R1's own matched events, no context event."""
    host, _, m1, m2 = case
    first, _ = l2_run(1)
    plain = runs(compare(tmp_path / "a", [host], [m1, m2]))
    lines = [record(first, host), summary(1)]
    r1, r2 = runs(compare(tmp_path / "b", [host], [m1, m2], lines))
    assert r1 == plain[0]
    assert "own_repeat_records" not in r1
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_IN_INCIDENT"


def test_record_repeating_the_detected_runs_own_activity_is_informational(tmp_path):
    """A record that ties only to an EVALUATED run is that run's own repeat."""
    first, m1 = l2_run(1)
    again, _ = l2_run(1)
    event = deepcopy(bound(again)["net"])
    event["event_id"] = f"{ENDPOINT}:evt-0001000000aa"
    event["timestamp_utc"] = stamp(21)
    event["network"]["src_port"] = 50555
    host = deepcopy(first)
    host["evidence"].append({"event_id": event["event_id"], "role": "context", "event": event})
    m1 = deepcopy(m1)
    step = deepcopy(m1["steps"][1]) | {
        "src_port": 50555,
        "start_utc": stamp(20.999),
        "end_utc": stamp(21.001),
    }
    m1["steps"].append(step)
    start = bound(first)["bin"]
    value = record(first, host)
    value |= {
        "trigger_event_id": event["event_id"],
        "matched_at_utc": event["timestamp_utc"],
        "bindings": {"bin": start["event_id"], "net": event["event_id"]},
        "bound_events": {"bin": start, "net": event},
    }
    (r1,) = compare(tmp_path, [host], [m1], [value, summary(1)])["runs"]
    assert r1["status"] == "EVALUATED"
    assert r1["own_repeat_records"] == 1


@pytest.mark.parametrize(
    "change",
    [
        {"matched_at_utc": stamp(59)},                      # not the latest bound event time
        {"trigger_event_id": "linux-vm-01:evt-unknown"},    # not one of the bindings
        {"record_format_version": "2.0"},
        {"incident_version": None},                         # added_as_context needs it
        {"unexpected": 1},
    ],
)
def test_malformed_record_is_an_input_error(tmp_path, case, change):
    host, second, m1, m2 = case
    value = {k: v for k, v in (record(second, host) | change).items() if v is not None}
    compare(tmp_path, [host], [m1, m2], [value, summary(1)], expected_exit=2)


def test_non_json_record_line_is_an_input_error(tmp_path, case):
    host, _, m1, m2 = case
    compare(tmp_path, [host], [m1, m2], ["{not json", summary(1)], expected_exit=2)
