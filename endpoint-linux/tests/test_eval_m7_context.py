"""M7 case C (design §6): context-only runs from Core suppression records.

Every input here is SYNTHETIC: incidents built by the real A4a builder from synthetic
events, then edited in memory, and hand-written records in format 1.0 of the
suppression-record interface rev 3 (producer "synthetic-test"). The exception is the
a4b-context-eviction fixture: synthetic events, but incidents and records are real
output of PR #25's A4b-B builder and recorder (see the fixture README).
"""

import gzip
import json
from copy import deepcopy
from hashlib import sha256
from pathlib import Path

import pytest
from nexus_contracts import HostEvent
from nexus_eval.__main__ import main
from nexus_eval.digest import event_digest
from test_eval_m7 import ENDPOINT, by_manifest, l2_run
from test_eval_m8 import stamp

RULE = "NX-LIN-003"
PRODUCER = {"package": "synthetic-test", "version": "0", "git_sha": "unknown"}


def occ(name):
    """A well-formed digest or id (64 lowercase hex) that belongs to nothing."""
    return sha256(name.encode()).hexdigest()


IDENTITY_KEYS = [
    "endpoint_id", "rule_id", "rule_version", "root_process_instance_id",
    "counting_process_instance_id", "trigger_event_id", "matched_at_utc", "bindings",
]


def identify(value):
    """`value` with occurrence_id recomputed from its own fields (rev 3 section 3). Written
    out here, not imported, so the tests do not check M7's identity with itself."""
    text = json.dumps(
        {key: value[key] for key in IDENTITY_KEYS},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    )
    value["occurrence_id"] = sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    return value


def digests(events):
    """bound_events entries for published event dicts: id and rev 3 digest."""
    return {
        step: {"event_id": event["event_id"], "event_sha256": event_digest(HostEvent.model_validate(event))}
        for step, event in events.items()
    }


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


def record(incident, host, version=1, trigger="net", **changes):
    """SYNTHETIC format 1.0 record for `incident`'s run, merged into `host` with complete
    evidence. `trigger` names the triggering step: another trigger is another detection."""
    events = bound(incident)
    value = {
        "record_format_version": "1.0",
        "occurrence_id": None,
        "producer": PRODUCER,
        "endpoint_id": ENDPOINT,
        "os": "linux",
        "rule_id": RULE,
        "rule_version": "1.0",
        "root_process_instance_id": host["root_process_instance_id"],
        "counting_process_instance_id": None,
        "trigger_event_id": events[trigger]["event_id"],
        "matched_at_utc": events["net"]["timestamp_utc"],
        "bindings": {step: event["event_id"] for step, event in events.items()},
        "bound_events": digests(events),
        "disposition": "merged",
        "reason": None,
        "incident_id": host["incident_id"],
        "incident_version": version,
        "evidence": "complete",
        "already_represented": False,
    }
    value |= changes
    return value if "occurrence_id" in changes else identify(value)


def summary(records, failures=0):
    return {"kind": "summary", "records": records, "recording_failures": failures}


def compare(tmp_path, incidents, manifests, lines=None, expected_exit=0, raw=None):
    """Run the real CLI; `lines` (JSON objects or raw strings), or `raw` bytes, becomes the
    record file."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    inc = tmp_path / "incidents.json"
    inc.write_text(json.dumps(incidents))
    directory = tmp_path / "manifests"
    directory.mkdir()
    for index, item in enumerate(manifests):
        (directory / f"{index}.json").write_text(json.dumps(item))
    md, data = tmp_path / "report.md", tmp_path / "report.json"
    args = ["compare", "--incidents", str(inc), "--manifests", str(directory)]
    if lines is not None or raw is not None:
        path = tmp_path / "records.jsonl"
        if raw is not None:
            path.write_bytes(raw)
        else:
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


# Fields a CONTEXT_ONLY run may change in the detected run's row: it joins the
# incident's sharing runs (§5, §6 "R1's precision excludes ..."). Everything else,
# including status, recall, coverage and root, must stay identical.
SHARING_FIELDS = {
    "edge_precision", "relationships", "edges_attributed_to_other_runs", "diagnostics",
    "sharing_runs", "shared_processes", "shared_incident_precision",
    "verified_correct_with_passing_edge_audit",
}


def only_sharing_changed(after, before):
    keys = (set(after) | set(before)) - SHARING_FIELDS
    assert {k: after.get(k) for k in keys} == {k: before.get(k) for k in keys}
    assert [d for d in after["diagnostics"] if d not in ("SHARED_INCIDENT", "SHARED_PROCESS")] == before["diagnostics"]
    assert "SHARED_INCIDENT" in after["diagnostics"]


def runs(report):
    rows = by_manifest(report)
    return rows["0.json"], rows["1.json"]


def test_record_makes_the_repeat_context_only_and_leaves_the_detected_run_unchanged(tmp_path, case):
    host, second, m1, m2 = case
    plain = runs(compare(tmp_path / "a", [host], [m1, m2]))
    report = compare(tmp_path / "b", [host], [m1, m2], [record(second, host), summary(1)])
    r1, r2 = runs(report)
    # Commit 5: R1's status and figures other than precision are unchanged; its
    # precision drops the one edge proven correct for R2 (design §5/§6).
    only_sharing_changed(r1, plain[0])
    assert r1["status"] == "EVALUATED"
    assert r1["sharing_runs"] == ["0.json", "1.json"]
    assert r1["edge_precision"]["excluded_edges"] == 1
    assert (plain[0]["edge_precision"]["denominator"], r1["edge_precision"]["denominator"]) == (2, 1)
    assert [e["justified_by"][0]["manifest"]["name"] for e in r1["edges_attributed_to_other_runs"]] == ["1.json"]
    assert r2["status"] == r2["association"] == "CONTEXT_ONLY"
    assert r2["detection_credit"] is False
    assert r2["context_incident"]["incident_id"] == host["incident_id"]
    assert r2["context_records"] == 1
    assert r2["diagnostics"] == ["RUN_REPRESENTED_AS_CONTEXT"]
    assert r2["root"]["reason_code"] == "CONTEXT_ONLY_RUN"
    assert r2["process_recall"]["value"] is None
    assert r2["context_tie"] == [
        {"occurrence_id": record(second, host)["occurrence_id"], "checked_version": 1,
         "context_steps": ["bin", "net"], "reused_matched_steps": []}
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


@pytest.mark.parametrize(
    "tail,complete",
    [
        ([], False),                                   # no summary
        ([summary(1, failures=1)], False),             # a recording failure
        ([summary(2)], False),                         # count does not match
        ([summary(1)], True),                          # control: complete
    ],
)
def test_context_only_row_says_when_its_record_file_is_incomplete(tmp_path, case, tail, complete):
    """Review item 3: a tied record from an incomplete file still gives CONTEXT_ONLY (a lost
    competing record cannot be ruled out, so C5 is not certified); the row says so."""
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), *tail])
    r2 = runs(report)[1]
    assert r2["status"] == "CONTEXT_ONLY"
    assert report["suppression_record_input"]["records_file_complete"] is complete
    expected = ["RUN_REPRESENTED_AS_CONTEXT"] + ([] if complete else ["RECORD_FILE_INCOMPLETE"])
    assert r2["diagnostics"] == expected
    assert ("RECORD_FILE_INCOMPLETE" in report["markdown"]) is not complete


def test_ambiguous_row_from_records_says_when_its_record_file_is_incomplete(tmp_path, case):
    """Review item 3: the same diagnostic on a row that records leave ambiguous."""
    host, second, m1, m2 = case
    third, _ = l2_run(3)
    elsewhere = with_context(third, second)
    lines = [record(second, host), record(second, elsewhere, trigger="bin")]
    _, r2 = runs(compare(tmp_path, [host, elsewhere], [m1, m2], lines))
    assert r2["status"] == "AMBIGUOUS_INCIDENT"
    assert r2["diagnostics"][-2:] == ["MULTIPLE_CONTEXT_REPRESENTATIONS", "RECORD_FILE_INCOMPLETE"]


def test_record_for_another_rule_or_endpoint_is_no_record(tmp_path, case):
    host, second, m1, m2 = case
    other = record(second, host, rule_id="NX-LIN-001")
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [other, summary(1)]))
    assert r2["possible_context_repeat_reason"] == "NO_SUPPRESSION_RECORD"


@pytest.mark.parametrize("disposition", ["promoted", "rejected", "dropped_capacity", "unsupported"])
def test_record_core_did_not_merge_never_ties(tmp_path, case, disposition):
    """Control 5 under rev 3 section 6: only Core's merged or duplicate records can tie, even
    with complete evidence (promoted events became the new incident's own matched evidence)."""
    host, second, m1, m2 = case
    lines = [record(second, host, disposition=disposition), summary(1)]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_DISPOSITION_NO_CREDIT"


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
    value["bound_events"]["bin"] = digests(bound(first))["bin"]
    identify(value)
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


def test_record_naming_an_unsupplied_version_is_never_checked_on_a_later_one(tmp_path, case):
    """Rev 3 section 5: a later version is not assumed to keep the context, so M7 never
    falls back to it, even when (as here) it holds the same events. No credit."""
    host, second, m1, m2 = case
    later = deepcopy(host) | {"incident_version": 2}
    lines = [record(second, host, version=1), summary(1)]
    _, r2 = runs(compare(tmp_path, [later], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert "context_records" not in r2 and "context_tie" not in r2
    assert r2["possible_context_repeat_reason"] == "RECORD_NAMED_VERSION_NOT_SUPPLIED"


def without_events(incident, *event_types, of="m7-2"):
    """SYNTHETIC: `incident` with run `of`'s events of these types dropped, as an A4b-B
    later version can drop context an earlier version held (PR #25 review N2)."""
    result = deepcopy(incident)
    result["evidence"] = [
        item
        for item in result["evidence"]
        if not (
            item["event"]["process_instance_id"] == f"{ENDPOINT}:{of}"
            and item["event"]["event_type"] in event_types
        )
    ]
    return result


def test_unsupplied_named_version_is_not_blamed_on_a_later_version(tmp_path, case):
    """Review item 4: v1 (named) is not supplied; v2 kept R2's start but dropped its
    connect. The record is not shown absent from the incident: its version is missing."""
    host, second, m1, m2 = case
    later = without_events(host, "network_connect") | {"incident_version": 2}
    lines = [record(second, host, version=1), summary(1)]
    _, r2 = runs(compare(tmp_path, [later], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["diagnostics"] == ["INSUFFICIENT_RUN_ASSOCIATION", "POSSIBLE_CONTEXT_REPEAT"]
    assert r2["possible_context_repeat_reason"] == "RECORD_NAMED_VERSION_NOT_SUPPLIED"


def test_unsupplied_named_version_is_reported_when_the_later_one_kept_only_the_node(tmp_path, case):
    """Review item 4: v2 dropped all R2's events (its process node stays). The record still
    names R2's incident, so the row says so instead of carrying no diagnostic at all."""
    host, second, m1, m2 = case
    later = without_events(host, "network_connect", "process_start") | {"incident_version": 2}
    assert not [i for i in later["evidence"] if i["event"]["process_instance_id"].endswith("m7-2")]
    lines = [record(second, host, version=1), summary(1)]
    _, r2 = runs(compare(tmp_path, [later], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["diagnostics"] == ["INSUFFICIENT_RUN_ASSOCIATION", "POSSIBLE_CONTEXT_REPEAT"]
    assert r2["possible_context_repeat_reason"] == "RECORD_NAMED_VERSION_NOT_SUPPLIED"


def test_unsupplied_named_version_with_only_older_versions_supplied(tmp_path, case):
    """The record names v2; only v1, which predates the context, is supplied."""
    from nexus_eval.context import NAMED_VERSION_NOT_SUPPLIED, place
    from nexus_eval.inputs import load_incidents
    from nexus_eval.records import SuppressionRecord

    host, second, m1, m2 = case
    path = tmp_path / "one.json"
    path.write_text(json.dumps([host]))
    _, groups = load_incidents(path)
    raw = json.loads(json.dumps(record(second, host, version=2)))
    value = SuppressionRecord.model_validate(raw)
    assert place(value, groups).level == NAMED_VERSION_NOT_SUPPLIED


def test_unsupplied_named_version_needs_a_verified_process_of_the_run(tmp_path, case):
    """Control: a record that names an unsupplied version flags only a run whose process
    the checked version holds. R3 is not in the incident at all: no diagnostic."""
    host, second, m1, m2 = case
    _, m3 = l2_run(3)
    later = without_events(host, "network_connect", "process_start") | {"incident_version": 2}
    lines = [record(second, host, version=1), summary(1)]
    rows = by_manifest(compare(tmp_path, [later], [m1, m2, m3], lines))
    assert rows["2.json"]["status"] == "MISSING_INCIDENT"
    assert "POSSIBLE_CONTEXT_REPEAT" not in rows["2.json"]["diagnostics"]
    assert rows["1.json"]["possible_context_repeat_reason"] == "RECORD_NAMED_VERSION_NOT_SUPPLIED"


@pytest.mark.parametrize(
    "root",
    [f"{ENDPOINT}:no-such-process", f"{ENDPOINT}:m7-2"],  # unknown; the repeat's own process
)
def test_record_whose_root_contradicts_the_incident_does_not_tie(tmp_path, case, root):
    """Review item 1: the host incident's root is R1's m7-1. A record naming another root
    establishes no attribution and says why."""
    host, second, m1, m2 = case
    assert host["root_process_instance_id"] == f"{ENDPOINT}:m7-1"
    lines = [record(second, host, root_process_instance_id=root), summary(1)]
    r1, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["diagnostics"] == ["INSUFFICIENT_RUN_ASSOCIATION", "POSSIBLE_CONTEXT_REPEAT"]
    assert r2["possible_context_repeat_reason"] == "RECORD_ROOT_CONTRADICTS_INCIDENT"
    assert "SHARED_INCIDENT" not in r1["diagnostics"]


def test_root_mismatch_ranks_between_missing_evidence_and_not_tied(tmp_path, case):
    """Provisional reason rule: a root mismatch is further than a version lacking the
    events and not as far as a record that reached C3."""
    from nexus_eval.context import NOT_TIED, ROOT_CONTRADICTS_INCIDENT, VERSION_LACKS_EVIDENCE

    assert VERSION_LACKS_EVIDENCE < ROOT_CONTRADICTS_INCIDENT < NOT_TIED


def evicted_chain(host):
    """SYNTHETIC A4b-B shape: v1 holds R2's context, v2 dropped all R2's events."""
    v2 = without_events(host, "network_connect", "process_start") | {"incident_version": 2}
    return [host, v2]


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"root_process_instance_id": f"{ENDPOINT}:m7-2"}, "RECORD_ROOT_CONTRADICTS_INCIDENT"),
        ({"rule_version": "9.9"}, "RECORD_RULE_UNKNOWN"),  # not in contracts/rules
    ],
)
def test_failed_record_is_flagged_when_only_an_earlier_version_holds_the_context(
    tmp_path, case, change, reason
):
    """A4b-B: the named v1 is supplied and holds R2's context, v2 dropped it, and the
    record fails. The row is flagged; nothing else about it changes."""
    host, second, m1, m2 = case
    lines = [record(second, host, version=1, **change), summary(1)]
    r1, r2 = runs(compare(tmp_path, evicted_chain(host), [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["diagnostics"] == ["INSUFFICIENT_RUN_ASSOCIATION", "POSSIBLE_CONTEXT_REPEAT"]
    assert r2["possible_context_repeat_reason"] == reason
    assert "POSSIBLE_CONTEXT_REPEAT" not in r1["diagnostics"]


def test_evicted_context_is_flagged_without_a_record_file(tmp_path, case):
    host, _, m1, m2 = case
    report = compare(tmp_path, evicted_chain(host), [m1, m2])
    _, r2 = runs(report)
    assert r2["possible_context_repeat_reason"] == "RECORDS_NOT_SUPPLIED"
    assert report["detection_rates"]["session"]["possible_context_repeat_runs"] == 1


def test_run_with_no_repeat_is_not_flagged_by_an_earlier_version(tmp_path, case):
    """Control: R3 never appears in any version; only R2 (evicted context) is flagged,
    and R3's row is the same as in a report without the earlier version."""
    host, second, m1, m2 = case
    _, m3 = l2_run(3)
    lines = [record(second, host, version=1, rule_version="9.9"), summary(1)]
    chain = compare(tmp_path / "a", evicted_chain(host), [m1, m2, m3], lines)
    alone = compare(tmp_path / "b", evicted_chain(host)[1:], [m1, m2, m3], lines)
    rows, plain = by_manifest(chain), by_manifest(alone)
    assert rows["2.json"]["status"] == "MISSING_INCIDENT"
    assert "POSSIBLE_CONTEXT_REPEAT" not in rows["2.json"]["diagnostics"]
    assert rows["2.json"] == plain["2.json"]
    assert rows["1.json"]["possible_context_repeat_reason"] == "RECORD_RULE_UNKNOWN"


EVICTION = Path(__file__).parent / "data/eval/a4b-context-eviction"
KEPT = Path(__file__).parent / "data/eval/a4b-context-kept"


def eviction_fixture():
    """SYNTHETIC events; REAL incidents and records from PR #25's builder and recorder
    (c24e435); see the fixture README and generate_a4b_fixtures.py."""
    incidents = json.loads(gzip.decompress((EVICTION / "incidents.json.gz").read_bytes()))
    manifests = [json.loads((EVICTION / f"manifests/{n}.json").read_text()) for n in (0, 1)]
    lines = (EVICTION / "records.jsonl").read_text().splitlines()
    return incidents, manifests, lines


def test_real_builder_context_eviction_fixture_shape():
    incidents, _, lines = eviction_fixture()
    p2 = f"{ENDPOINT}:p2"
    held = [
        sum(item["event"]["process_instance_id"] == p2 for item in v["evidence"]) for v in incidents
    ]
    assert [v["incident_version"] for v in incidents] == [1, 2]
    assert held == [2, 0]  # v1 holds R2's start and connect as context; v2 evicted both
    assert any(node["process_instance_id"] == p2 for node in incidents[1]["process_nodes"])
    assert json.loads(lines[0])["incident_version"] == 1


def kept_fixture():
    """SYNTHETIC events; REAL incidents and record (PR #25 c24e435); v2 keeps R2's context."""
    incidents = json.loads(gzip.decompress((KEPT / "incidents.json.gz").read_bytes()))
    manifests = [json.loads((KEPT / f"manifests/{n}.json").read_text()) for n in (0, 1)]
    return incidents, manifests, (KEPT / "records.jsonl").read_text().splitlines()


def test_real_builder_kept_context_fixture_shape():
    """v1 and v2 both publish R2's two events as context with the record's digests."""
    incidents, _, lines = kept_fixture()
    raw = json.loads(lines[0])
    assert [v["incident_version"] for v in incidents] == [1, 2]
    assert raw["incident_version"] == 1
    for version in incidents:
        published = {i["event_id"]: i for i in version["evidence"]}
        for entry in raw["bound_events"].values():
            item = published[entry["event_id"]]
            assert item["role"] == "context"
            assert event_digest(HostEvent.model_validate(item["event"])) == entry["event_sha256"]


@pytest.mark.parametrize(
    "supplied,status,reason,checked",
    [
        ("all", "CONTEXT_ONLY", None, 1),
        ("v1", "CONTEXT_ONLY", None, 1),
        ("v2", "UNASSOCIATED", "RECORD_NAMED_VERSION_NOT_SUPPLIED", None),
    ],
)
def test_real_builder_kept_context_is_checked_on_the_named_version_only(
    tmp_path, supplied, status, reason, checked
):
    """Rev 3 section 5 on real output: v2 holds R2's events unchanged, but the record names
    v1. Without v1 the row says so and gets no credit; it is never tied through v2."""
    incidents, manifests, lines = kept_fixture()
    incidents = {"all": incidents, "v1": incidents[:1], "v2": incidents[1:]}[supplied]
    row = by_manifest(compare(tmp_path, incidents, manifests, lines))["1.json"]
    assert row["status"] == status
    assert row.get("possible_context_repeat_reason") == reason
    assert [tie["checked_version"] for tie in row.get("context_tie", [])] == ([checked] if checked else [])


DISPOSITIONS = Path(__file__).parent / "data/eval/a4b-dispositions"
DISPOSITION_CASES = [
    "merged", "duplicate", "promoted", "rejected", "dropped_capacity", "unsupported", "partial", "none",
]


def disposition_case(tmp_path, case):
    """The real record of `case` and its builder's published versions, as M7 loads them."""
    from nexus_eval.inputs import load_incidents
    from nexus_eval.records import load_records

    loaded = load_records(DISPOSITIONS / "records.jsonl")
    entry = loaded.entries[DISPOSITION_CASES.index(case)]
    versions = json.loads(gzip.decompress((DISPOSITIONS / f"incidents/{case}.json.gz").read_bytes()))
    path = tmp_path / f"{case}.json"
    path.write_text(json.dumps(versions))
    groups = load_incidents(path)[1] if versions else {}
    return loaded, entry.record, groups


def test_real_disposition_file_loads_and_is_incomplete(tmp_path):
    loaded, _, _ = disposition_case(tmp_path, "merged")
    assert len(loaded.entries) == 8 and loaded.complete is False
    assert [e.record.disposition for e in loaded.entries] == [
        "merged", "duplicate", "promoted", "rejected", "dropped_capacity", "unsupported", "merged", "duplicate",
    ]
    assert [e.record.evidence for e in loaded.entries] == [
        "complete", "complete", "complete", None, None, None, "partial", "none",
    ]


@pytest.mark.parametrize(
    "case,level",
    [
        ("promoted", "DISPOSITION_NO_CREDIT"),
        ("rejected", "DISPOSITION_NO_CREDIT"),
        ("dropped_capacity", "DISPOSITION_NO_CREDIT"),
        ("unsupported", "DISPOSITION_NO_CREDIT"),
        ("partial", "EVIDENCE_INCOMPLETE"),
        ("none", "EVIDENCE_INCOMPLETE"),
        ("duplicate", "NOT_IN_INCIDENT"),   # every bound event already matched: no context event
        ("merged", "TIED"),                 # M7's own digest check confirms Core's complete
    ],
)
def test_real_disposition_record_earns_credit_only_as_rev_3_allows(tmp_path, case, level):
    from nexus_eval import context

    _, record, groups = disposition_case(tmp_path, case)
    assert context.place(record, groups).level == getattr(context, level)


def test_real_record_file_loads_in_format_1_0():
    """Rev 3 records as Core writes them: every key, producer metadata, digests only."""
    from nexus_eval.records import load_records

    loaded = load_records(EVICTION / "records.jsonl")
    assert loaded.complete is True
    assert loaded.summary() | {"sha256": "-"} == {
        "name": "records.jsonl", "sha256": "-", "record_lines": 1, "occurrences": 1,
        "records_file_complete": True, "recording_failures": 0,
        "lost": 0, "pending": 0, "write_failed": 0,
    }
    (entry,) = loaded.entries
    raw = json.loads((EVICTION / "records.jsonl").read_text().splitlines()[0])
    assert sorted(raw) == sorted(REQUIRED_KEYS)
    assert raw["producer"] == {
        "package": "nexus_endpoint_core",
        "version": "0.1.0",
        "git_sha": "c24e435213bb6cf67d80d69eefbcb48a8061ee49",
    }
    assert (raw["disposition"], raw["evidence"], raw["incident_version"]) == ("merged", "complete", 1)
    assert entry.record.occurrence_id == raw["occurrence_id"]


def test_real_record_digests_equal_m7s_digest_of_the_named_version():
    """Core's event_sha256 equals M7's own digest of the event published in v1."""
    incidents, _, lines = eviction_fixture()
    raw = json.loads(lines[0])
    published = {item["event_id"]: item["event"] for item in incidents[0]["evidence"]}
    for entry in raw["bound_events"].values():
        event = HostEvent.model_validate(published[entry["event_id"]])
        assert event_digest(event) == entry["event_sha256"]


def test_real_record_whose_published_event_changed_does_not_tie(tmp_path):
    """One field of R2's connect in v1 changed: the real record's digest no longer matches."""
    incidents, manifests, lines = eviction_fixture()
    net = json.loads(lines[0])["bindings"]["net"]
    item = next(i for i in incidents[0]["evidence"] if i["event_id"] == net)
    item["event"]["attributes"] = {"changed": True}
    rows = by_manifest(compare(tmp_path, incidents, manifests, lines))
    assert rows["1.json"]["status"] == "UNASSOCIATED"
    assert rows["1.json"]["possible_context_repeat_reason"] == "RECORD_EVENT_DIGEST_MISMATCH"


@pytest.mark.parametrize(
    "supplied,status,reason",
    [
        ("all", "CONTEXT_ONLY", None),
        ("latest", "UNASSOCIATED", "RECORD_NAMED_VERSION_NOT_SUPPLIED"),
    ],
)
def test_real_builder_context_eviction(tmp_path, supplied, status, reason):
    """Review item 4 on real A4b-B output: with v1 supplied the record ties R2; with only
    v2, which evicted R2's context, the row names the unsupplied version."""
    incidents, manifests, lines = eviction_fixture()
    if supplied == "latest":
        incidents = incidents[-1:]
    rows = by_manifest(compare(tmp_path, incidents, manifests, lines))
    assert rows["1.json"]["status"] == status
    assert rows["1.json"].get("possible_context_repeat_reason") == reason
    assert rows["0.json"]["status"] == "EVALUATED"


def test_real_builder_record_with_a_rewritten_root_does_not_tie(tmp_path):
    """Review item 1 on real A4b-B output: the builder's record carries the incident root
    (`sh`); rewritten to the repeat's own process it no longer ties R2."""
    incidents, manifests, lines = eviction_fixture()
    first = json.loads(lines[0])
    assert first["root_process_instance_id"] == incidents[0]["root_process_instance_id"]
    rewritten = identify(first | {"root_process_instance_id": f"{ENDPOINT}:p2"})
    lines = [json.dumps(rewritten), *lines[1:]]
    rows = by_manifest(compare(tmp_path, incidents, manifests, lines))
    assert rows["1.json"]["status"] == "UNASSOCIATED"
    assert "context_records" not in rows["1.json"]
    # v2 evicted R2's context; the supplied v1 still holds it, so the row is flagged.
    assert rows["1.json"]["possible_context_repeat_reason"] == "RECORD_ROOT_CONTRADICTS_INCIDENT"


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
        record(second, host, disposition="rejected"),
        record(second, host, trigger="bin"),
        summary(2),
    ]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"
    assert r2["status"] == "UNASSOCIATED"


def test_several_compatible_records_tie_one_run(tmp_path, case):
    """Control 15."""
    host, second, m1, m2 = case
    # Three detections: two triggers on the same bindings, and one binding a second copy of
    # the connect (same tuple, another event id), so each has its own identity.
    again = deepcopy(next(i for i in host["evidence"] if i["event_id"] == bound(second)["net"]["event_id"]))
    again["event_id"] = again["event"]["event_id"] = f"{ENDPOINT}:evt-0002000000bb"
    host["evidence"].append(again)
    third = record(second, host)
    third["bindings"]["net"] = third["trigger_event_id"] = again["event_id"]
    third["bound_events"]["net"] = digests({"net": again["event"]})["net"]
    lines = [record(second, host), record(second, host, trigger="bin"), identify(third)]
    ids = [line["occurrence_id"] for line in lines]
    assert len(set(ids)) == 3
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [*lines, summary(3)]))
    assert r2["status"] == "CONTEXT_ONLY"
    assert r2["context_records"] == 3
    assert [r["occurrence_id"] for r in r2["suppression_records"]] == ids


def test_identical_retry_counts_once_and_conflicting_retry_is_an_input_error(tmp_path, case):
    """Control 16."""
    host, second, m1, m2 = case
    again = record(second, host)
    report = compare(tmp_path / "a", [host], [m1, m2], [again, again, summary(2)])
    assert runs(report)[1]["context_records"] == 1
    assert report["suppression_record_input"]["occurrences"] == 1
    assert report["suppression_record_input"]["record_lines"] == 2
    changed = record(second, host, producer=PRODUCER | {"version": "1"})
    compare(tmp_path / "b", [host], [m1, m2], [again, changed, summary(2)], expected_exit=2)


def test_records_placing_the_run_in_two_incidents_are_ambiguous(tmp_path, case):
    """Control 8: MULTIPLE_CONTEXT_REPRESENTATIONS."""
    host, second, m1, m2 = case
    third, _ = l2_run(3)
    elsewhere = with_context(third, second)
    lines = [record(second, host), record(second, elsewhere, trigger="bin"), summary(2)]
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
        "bound_events": digests({"bin": start, "net": event}),
    }
    identify(value)
    report = compare(tmp_path, [host], [m1], [value, summary(1)])
    (r1,) = report["runs"]
    assert r1["status"] == "EVALUATED"
    assert r1["own_repeat_records"] == 1
    assert breakdown(report) == [("merged", "complete", False, "REPEATS_DETECTED_RUN")]


REQUIRED_KEYS = [
    "record_format_version", "occurrence_id", "producer", "endpoint_id", "os", "rule_id",
    "rule_version", "root_process_instance_id", "counting_process_instance_id",
    "trigger_event_id", "matched_at_utc", "bindings", "bound_events", "disposition",
    "reason", "incident_id", "incident_version", "evidence", "already_represented",
]


def test_record_helper_writes_all_19_keys(case):
    host, second, _, _ = case
    assert sorted(record(second, host)) == sorted(REQUIRED_KEYS)


@pytest.mark.parametrize("key", REQUIRED_KEYS)
def test_record_missing_a_key_is_malformed(tmp_path, case, key):
    """Rev 3 sections 2 and 7: every key is always present; null is written, not omitted."""
    host, second, m1, m2 = case
    value = record(second, host)
    del value[key]
    compare(tmp_path, [host], [m1, m2], [value, summary(1)], expected_exit=2)


def edit(value, path, new):
    """`value` with the item at `path` (keys) replaced by `new`, or removed when `new` is ...."""
    value = deepcopy(value)
    target = value
    for key in path[:-1]:
        target = target[key]
    if new is ...:
        del target[path[-1]]
    else:
        target[path[-1]] = new
    return value


@pytest.mark.parametrize(
    "path,new",
    [
        (("unexpected",), 1),                              # extra key in format 1.0
        (("occurrence_id",), "occ-1"),                     # not 64 lowercase hex
        (("occurrence_id",), occ("x").upper()),
        (("bound_events", "net", "event_sha256"), "E" * 64),   # malformed digest
        (("bound_events", "net", "event_sha256"), "e" * 63),
        (("bound_events", "net", "event_sha256"), ...),
        (("bound_events", "net", "extra"), 1),
        (("bound_events", "net", "event_id"), "linux-vm-01:evt-other"),  # contradicts bindings
        (("bound_events", "bin"), ...),                    # steps differ from bindings
        (("bindings",), {}),
        (("producer", "git_sha"), ...),
        (("producer", "extra"), 1),
        (("producer",), "core"),
        (("incident_version",), "1"),                      # wrong JSON type
        (("incident_version",), 0),
        (("already_represented",), "no"),
        (("rule_version",), None),                         # required, not nullable
        (("trigger_event_id",), None),
        (("disposition",), None),
        (("record_format_version",), 1),
    ],
)
def test_malformed_record_is_an_input_error(tmp_path, case, path, new):
    host, second, m1, m2 = case
    value = edit(record(second, host), path, new)
    compare(tmp_path, [host], [m1, m2], [value, summary(1)], expected_exit=2)


@pytest.mark.parametrize(
    "lines",
    [
        ["{not json"],
        [{"kind": "other"}],                                       # neither record nor summary
        [summary(0), summary(0)],                                  # summary not unique
        ["RECORD", summary(1), "RECORD"],                          # summary not last
        [summary(0) | {"extra": 1}],
        [summary(0) | {"records": -1}],
        [summary(0) | {"records": True}],
        [summary(1, failures=1) | {"lost": 1}],                    # partial breakdown
        [summary(1, failures=1) | {"lost": 1, "pending": 0}],
        [summary(0, failures=1) | {"lost": 0, "pending": 0, "write_failed": 0}],  # wrong sum
        ["RECORD", "RECORD-CHANGED", summary(2)],                  # one id, different content
        ["RECORD-SURROGATE", summary(1)],                          # invalid Unicode text
    ],
)
def test_malformed_record_file_is_an_input_error(tmp_path, case, lines):
    host, second, m1, m2 = case
    value = record(second, host)
    swap = {
        "RECORD": value,
        "RECORD-CHANGED": value | {"already_represented": True},
        "RECORD-SURROGATE": value | {"rule_id": "NX-LIN-003\udc80"},
    }
    lines = [swap.get(line, line) if isinstance(line, str) else line for line in lines]
    compare(tmp_path, [host], [m1, m2], lines, expected_exit=2)


@pytest.mark.parametrize(
    "raw",
    [
        b'{"kind": "summary", "records": 0, "recording_failures": 0}\xff\n',  # not UTF-8
    ],
)
def test_record_file_with_invalid_encoding_is_an_input_error(tmp_path, case, raw):
    host, _, m1, m2 = case
    compare(tmp_path, [host], [m1, m2], raw=raw, expected_exit=2)


@pytest.mark.parametrize(
    "key,new",
    [
        ("endpoint_id", "linux-vm-02"),
        ("rule_id", "NX-LIN-001"),
        ("rule_version", "9.9"),
        ("root_process_instance_id", f"{ENDPOINT}:other"),
        ("counting_process_instance_id", f"{ENDPOINT}:other"),
        ("trigger_event_id", f"{ENDPOINT}:evt-other"),
        ("matched_at_utc", "2026-11-15T10:00:00.000Z"),
        ("bindings", None),
    ],
)
def test_record_whose_fields_do_not_give_its_occurrence_id_is_malformed(tmp_path, case, key, new):
    """Rev 3 section 3: the id is the digest of these eight fields. A field changed under the
    same id is a malformed record, exit 2."""
    host, second, m1, m2 = case
    value = record(second, host)
    if key == "bindings":  # another step name, still consistent with bound_events
        value["bindings"]["extra"] = value["bindings"]["net"]
        value["bound_events"]["extra"] = value["bound_events"]["net"]
    else:
        value[key] = new
    compare(tmp_path, [host], [m1, m2], [value, summary(1)], expected_exit=2)


def test_record_with_another_wellformed_occurrence_id_is_malformed(tmp_path, case):
    host, second, m1, m2 = case
    value = record(second, host, occurrence_id=occ("not this record"))
    compare(tmp_path, [host], [m1, m2], [value, summary(1)], expected_exit=2)


@pytest.mark.parametrize(
    "change",
    [{"disposition": "rejected"}, {"evidence": "partial"}, {"incident_id": "linux-vm-01:INC-other"},
     {"already_represented": True}, {"reason": "text"}],
)
def test_fields_outside_the_identity_do_not_change_it(tmp_path, case, change):
    host, second, m1, m2 = case
    original = record(second, host)
    value = original | change
    assert identify(dict(value))["occurrence_id"] == original["occurrence_id"]
    compare(tmp_path, [host], [m1, m2], [value, summary(1)])


def test_unknown_format_version_is_not_held_to_the_1_0_identity(tmp_path, case):
    """Another format may identify differently: no credit and a reason, never exit 2."""
    host, second, m1, m2 = case
    value = record(second, host, record_format_version="2.0", occurrence_id=occ("2.0 identity"))
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["possible_context_repeat_reason"] == "RECORD_VALUE_UNKNOWN"


def test_real_core_occurrence_ids_equal_the_recomputed_ones():
    """Every record of the three real fixtures (Core's own ids, PR #25 c24e435)."""
    from nexus_eval.digest import occurrence_identity

    lines = [
        json.loads(line)
        for name in ("a4b-context-eviction", "a4b-context-kept", "a4b-dispositions")
        for line in (EVICTION.parent / name / "records.jsonl").read_text().splitlines()
    ]
    found = [line for line in lines if "kind" not in line]
    assert len(found) == 10
    for value in found:
        fields = {key: value[key] for key in IDENTITY_KEYS}
        assert occurrence_identity(**fields) == value["occurrence_id"] == identify(dict(value))["occurrence_id"]


def test_real_record_with_a_rewritten_root_and_the_old_id_is_malformed(tmp_path):
    incidents, manifests, lines = eviction_fixture()
    first = json.loads(lines[0]) | {"root_process_instance_id": f"{ENDPOINT}:p2"}
    compare(tmp_path, incidents, manifests, [json.dumps(first), *lines[1:]], expected_exit=2)


def breakdown(report):
    """Per record: (disposition, evidence, credit, reason_code), in file order."""
    return [
        (r["disposition"], r["evidence"], r["credit"], r["reason_code"])
        for r in report["suppression_record_breakdown"]
    ]


def test_every_record_has_a_breakdown_row(tmp_path, case):
    host, second, m1, m2 = case
    first, _ = l2_run(1)
    lines = [
        record(second, host),
        record(second, host, trigger="bin", disposition="rejected", evidence=None, incident_id=None,
               incident_version=None, root_process_instance_id=f"{ENDPOINT}:other"),
        record(second, host, trigger="bin", evidence="partial"),
        record(second, host, rule_id="NX-LIN-001"),
        record(second, host, matched_at_utc=stamp(59)),
        record(first, host),
    ]
    report = compare(tmp_path, [host], [m1, m2], [*lines, summary(6)])
    assert breakdown(report) == [
        # Line 5 (wrong matched time) is unverifiable: the credit of line 1 is provisional.
        ("merged", "complete", True, "CONTEXT_ONLY_PROVISIONAL"),
        ("rejected", None, False, "RECORD_DISPOSITION_NO_CREDIT"),
        ("merged", "partial", False, "RECORD_EVIDENCE_INCOMPLETE"),
        # Rule 001's binding checks refuse L2's events.
        ("merged", "complete", False, "RECORD_NOT_TIED"),
        ("merged", "complete", False, "RECORD_NOT_TIED"),
        ("merged", "complete", False, "RECORD_NOT_IN_INCIDENT"),
    ]
    rows = report["suppression_record_breakdown"]
    assert [r["line"] for r in rows] == [1, 2, 3, 4, 5, 6]
    assert [r["occurrence_id"] for r in rows] == [line["occurrence_id"] for line in lines]
    assert (rows[0]["run"], rows[0]["uniqueness_certified"]) == ("1.json", False)
    assert [r.get("uniqueness_effect") for r in rows] == [None] * 3 + ["COULD_HAVE_CLAIMED_CREDIT"] * 2 + [None]
    assert "run" not in rows[1] and "uniqueness_certified" not in rows[1]
    assert "| 2 |" in report["markdown"] and "RECORD_DISPOSITION_NO_CREDIT" in report["markdown"].replace("\\_", "_")
    assert "| not recorded |" in report["markdown"]


def test_breakdown_beside_an_unknown_value(tmp_path, case):
    host, second, m1, m2 = case
    lines = [record(second, host), record(second, host, trigger="bin", disposition="archived"), summary(2)]
    report = compare(tmp_path, [host], [m1, m2], lines)
    assert breakdown(report) == [
        ("merged", "complete", True, "CONTEXT_ONLY_PROVISIONAL"),
        ("archived", "complete", False, "RECORD_VALUE_UNKNOWN"),
    ]
    assert report["suppression_record_breakdown"][1]["unknown_values"] == ["disposition"]
    assert "archived (unknown value)" in report["markdown"]


def test_breakdown_never_certifies_or_confirms_an_incomplete_file(tmp_path, case):
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host)])
    (row,) = report["suppression_record_breakdown"]
    assert (row["credit"], row["uniqueness_certified"]) == (True, False)
    assert "uniqueness not certified" in report["markdown"]
    assert "confirmed" not in json.dumps(report).lower()


def test_breakdown_collapses_exact_duplicate_lines(tmp_path, case):
    host, second, m1, m2 = case
    value = record(second, host)
    report = compare(tmp_path, [host], [m1, m2], [value, value, summary(2)])
    assert breakdown(report) == [("merged", "complete", True, "CONTEXT_ONLY_CREDIT")]


def test_breakdown_reasons_for_ambiguous_records(tmp_path, case):
    host, second, m1, m2 = case
    third, _ = l2_run(3)
    elsewhere = with_context(third, second)
    lines = [record(second, host), record(second, elsewhere, trigger="bin"), summary(2)]
    report = compare(tmp_path / "a", [host, elsewhere], [m1, m2], lines)
    assert [r["reason_code"] for r in report["suppression_record_breakdown"]] == [
        "MULTIPLE_CONTEXT_REPRESENTATIONS"
    ] * 2
    twin = deepcopy(m2) | {"start_utc": stamp(39.999)}
    report = compare(tmp_path / "b", [host], [m1, m2, twin], [record(second, host), summary(1)])
    assert breakdown(report) == [("merged", "complete", False, "CONTEXT_RECORD_TIES_MULTIPLE_RUNS")]


def test_breakdown_escapes_untrusted_text(tmp_path, case):
    host, second, m1, m2 = case
    value = record(second, host, disposition="x|y\nz")
    report = compare(tmp_path, [host], [m1, m2], [value, summary(1)])
    row = next(line for line in report["markdown"].splitlines() if "unknown value" in line and line.startswith("| 1 |"))
    assert "x\\|y\\\\nz" in row  # the newline is shown as the two characters \n, not swallowed


def test_report_without_records_has_no_breakdown(tmp_path, case):
    host, _, m1, m2 = case
    assert "suppression_record_breakdown" not in compare(tmp_path, [host], [m1, m2])


def with_events(value, source):
    """`value` carrying the full published event of every bound step (rev 3 section 2)."""
    published = {item["event_id"]: item["event"] for item in source["evidence"]}
    value = deepcopy(value)
    for entry in value["bound_events"].values():
        entry["event"] = deepcopy(published[entry["event_id"]])
    return value


@pytest.mark.parametrize("carried", ["all", "one", "null"])
def test_full_bound_events_that_hash_to_their_digest_change_nothing(tmp_path, case, carried):
    host, second, m1, m2 = case
    plain = compare(tmp_path / "a", [host], [m1, m2], [record(second, host), summary(1)])
    value = with_events(record(second, host), host)
    if carried == "one":
        del value["bound_events"]["bin"]["event"]
    if carried == "null":
        for entry in value["bound_events"].values():
            entry["event"] = None
    report = compare(tmp_path / "b", [host], [m1, m2], [value, summary(1)])

    def without_file_hash(rows):  # the record file's own bytes differ
        for row in rows:
            for ref in row.get("suppression_records", []):
                del ref["sha256"]
        return rows

    assert without_file_hash(report["runs"]) == without_file_hash(plain["runs"])
    assert report["suppression_record_breakdown"] == plain["suppression_record_breakdown"]


@pytest.mark.parametrize("broken", ["changed_content", "another_event", "not_a_host_event", "unknown_key"])
def test_full_bound_event_that_contradicts_its_line_is_malformed(tmp_path, case, broken):
    host, second, m1, m2 = case
    value = with_events(record(second, host), host)
    entry = value["bound_events"]["net"]
    if broken == "changed_content":
        entry["event"]["attributes"] = {"changed": True}
    if broken == "another_event":  # right digest for itself, but not the entry's event id
        entry["event"] = deepcopy(value["bound_events"]["bin"]["event"])
        entry["event_sha256"] = digests({"net": entry["event"]})["net"]["event_sha256"]
    if broken == "not_a_host_event":
        entry["event"] = {"event_id": entry["event_id"]}
        text = json.dumps(entry["event"], separators=(",", ":"))  # its own digest is right
        entry["event_sha256"] = sha256(text.encode()).hexdigest()
    if broken == "unknown_key":
        entry["event"]["not_in_the_contract"] = 1
    compare(tmp_path, [host], [m1, m2], [value, summary(1)], expected_exit=2)


def test_record_event_never_replaces_the_incident_event(tmp_path, case):
    """A self-consistent record whose event differs from the published one still fails
    M7's digest check against the incident: no credit."""
    host, second, m1, m2 = case
    value = with_events(record(second, host), host)
    entry = value["bound_events"]["net"]
    entry["event"]["attributes"] = {"changed": True}
    entry["event_sha256"] = digests({"net": entry["event"]})["net"]["event_sha256"]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert "RECORD_EVIDENCE_DISAGREES" in r2["diagnostics"]


def test_summary_breakdown_that_sums_is_loaded_and_reported(tmp_path, case):
    host, second, m1, m2 = case
    tail = summary(1, failures=3) | {"lost": 1, "pending": 2, "write_failed": 0}
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), tail])
    assert report["suppression_record_input"] | {"sha256": "-"} == {
        "name": "records.jsonl", "sha256": "-", "record_lines": 1, "occurrences": 1,
        "records_file_complete": False, "recording_failures": 3,
        "lost": 1, "pending": 2, "write_failed": 0,
    }
    assert "1 lost, 2 pending, 0 write_failed" in report["markdown"]


@pytest.mark.parametrize(
    "change",
    [
        {"matched_at_utc": stamp(59)},                       # not the latest bound event time
        {"matched_at_utc": "2026-11-15T10:00:21.200+00:00"},  # not UTC milliseconds with Z
        {"trigger_event_id": "linux-vm-01:evt-unknown"},     # not one of the bindings
    ],
)
def test_inconsistent_record_earns_no_credit_and_is_not_malformed(tmp_path, case, change):
    """Rev 3 section 7 lists what is malformed; these are not on the list. The record cannot
    tie (no credit, a reason) and the run is evaluated with exit 0."""
    host, second, m1, m2 = case
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [record(second, host, **change), summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"


@pytest.mark.parametrize("evidence", ["partial", "none", None])
@pytest.mark.parametrize("disposition", ["merged", "duplicate"])
def test_record_without_complete_evidence_never_ties(tmp_path, case, disposition, evidence):
    """Rev 3 section 6: partial, none (or no evidence value) never earn credit, even when the
    supplied version would hold every bound event."""
    host, second, m1, m2 = case
    lines = [record(second, host, disposition=disposition, evidence=evidence), summary(1)]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert "context_records" not in r2
    assert r2["possible_context_repeat_reason"] == "RECORD_EVIDENCE_INCOMPLETE"


def test_duplicate_record_with_complete_evidence_and_context_ties(tmp_path, case):
    """Core's duplicate is credited like merged when M7's own checks hold (here R2's events
    are context in the incident)."""
    host, second, m1, m2 = case
    lines = [record(second, host, disposition="duplicate", already_represented=True), summary(1)]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["status"] == "CONTEXT_ONLY"


@pytest.mark.parametrize(
    "lacks,reason",
    [(True, "RECORD_VERSION_LACKS_EVIDENCE"), (False, "RECORD_EVENT_DIGEST_MISMATCH")],
)
def test_complete_claim_that_m7_cannot_confirm_says_evidence_disagrees(tmp_path, case, lacks, reason):
    """Core says complete; M7 recomputes by digest and finds an event missing or different.
    No credit, and the row says that Core's claim and M7's check disagree."""
    host, second, m1, m2 = case
    lines = [record(second, host), summary(1)]
    changed = deepcopy(host)
    net = bound(second)["net"]["event_id"]
    if lacks:
        changed["evidence"] = [i for i in changed["evidence"] if i["event_id"] != net]
    else:
        next(i for i in changed["evidence"] if i["event_id"] == net)["event"]["attributes"] = {"x": 1}
    _, r2 = runs(compare(tmp_path, [changed], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == reason
    assert "RECORD_EVIDENCE_DISAGREES" in r2["diagnostics"]


def test_failure_that_is_not_about_evidence_does_not_say_evidence_disagrees(tmp_path, case):
    host, second, m1, m2 = case
    root = f"{ENDPOINT}:m7-2"
    lines = [record(second, host, root_process_instance_id=root), summary(1)]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert "RECORD_EVIDENCE_DISAGREES" not in r2["diagnostics"]


def test_record_with_an_unknown_rule_version_earns_no_credit(tmp_path, case):
    """Rev 3 section 6: (rule_id, rule_version) is checked against contracts/rules; M7 never
    substitutes another version. No credit, and the reason."""
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host, rule_version="2.0"), summary(1)])
    _, r2 = runs(report)
    assert r2["status"] == "UNASSOCIATED"
    assert "context_records" not in r2
    assert r2["possible_context_repeat_reason"] == "RECORD_RULE_UNKNOWN"
    assert report["suppression_record_input"]["records_with_unknown_values"] == 1


def test_record_of_an_unknown_rule_does_not_change_another_rules_run(tmp_path, case):
    """Policy D: NX-LIN-999 is no row's rule, so the L2 run still has no record."""
    host, second, m1, m2 = case
    lines = [record(second, host, rule_id="NX-LIN-999"), summary(1)]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["possible_context_repeat_reason"] == "NO_SUPPRESSION_RECORD"


def canonical_rules():
    from nexus_endpoint_core.rules import load_rules
    from nexus_eval.evidence import RULE_DIRECTORY

    return sorted(((r.id, r.version), r) for r in load_rules(RULE_DIRECTORY, strict=True))


@pytest.mark.parametrize("key,rule", canonical_rules(), ids=lambda v: "-".join(v) if isinstance(v, tuple) else "")
def test_counting_process_follows_the_rule_kind(case, key, rule):
    """Rev 3 section 2: a threshold rule's record names its counting process; a single or
    sequence rule's record has null. Decided by the canonical rule's kind, for every rule."""
    from nexus_eval.context import counting_process_fits
    from nexus_eval.records import SuppressionRecord

    host, second, _, _ = case
    value = record(second, host, rule_id=key[0], rule_version=key[1])
    named = SuppressionRecord.model_validate(value | {"counting_process_instance_id": f"{ENDPOINT}:p"})
    null = SuppressionRecord.model_validate(value | {"counting_process_instance_id": None})
    threshold = rule.kind == "threshold"
    assert (counting_process_fits(named, rule), counting_process_fits(null, rule)) == (threshold, not threshold)


def test_sequence_record_naming_a_counting_process_does_not_tie(tmp_path, case):
    host, second, m1, m2 = case
    lines = [record(second, host, counting_process_instance_id=f"{ENDPOINT}:m7-2"), summary(1)]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"


@pytest.mark.parametrize("change", [{"incident_version": None}, {"incident_id": None}])
def test_merged_record_without_a_named_version_earns_no_credit(tmp_path, case, change):
    """Well-formed (null is allowed) but it names no frozen version to check: no credit."""
    host, second, m1, m2 = case
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [record(second, host, **change), summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_IN_INCIDENT"


@pytest.mark.parametrize(
    "change",
    [
        {"record_format_version": "2.0"},
        {"record_format_version": "2.0", "future_key": {"any": 1}},
        {"disposition": "archived"},
        {"evidence": "most"},
    ],
)
def test_unknown_record_value_earns_no_credit_and_is_not_malformed(tmp_path, case, change):
    """Rev 3 section 6: an unknown value earns no credit and is reported. Never exit 2."""
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host, **change), summary(1)])
    _, r2 = runs(report)
    assert r2["status"] == "UNASSOCIATED"
    assert "context_records" not in r2
    assert r2["possible_context_repeat_reason"] == "RECORD_VALUE_UNKNOWN"
    assert report["suppression_record_input"]["records_with_unknown_values"] == 1
    assert "1 record(s) with unknown values" in report["markdown"]


def test_unknown_value_record_of_another_rule_does_not_change_this_run(tmp_path, case):
    """Policy D: the run has no record of its own rule."""
    host, second, m1, m2 = case
    other = record(second, host, rule_id="NX-LIN-001", disposition="archived")
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [other, summary(1)]))
    assert r2["possible_context_repeat_reason"] == "NO_SUPPRESSION_RECORD"


def bad_record(second, host, condition):
    """A second record (other trigger) that fails exactly one rev 3 section 6 condition."""
    other = f"{ENDPOINT}:m7-2"
    changes = {
        "record_format_version": {"record_format_version": "2.0"},
        "disposition": {"disposition": "archived"},
        "evidence": {"evidence": "most"},
        "rule": {"rule_version": "9.9"},
        "digest": {},
        "event_absent": {},
        "root": {"root_process_instance_id": other},
        "version_not_supplied": {"version": 7},
        "incident_not_supplied": {"incident_id": f"{ENDPOINT}:INC-nowhere"},
    }[condition]
    value = record(second, host, trigger="bin", **changes)
    if condition == "digest":
        value["bound_events"]["net"]["event_sha256"] = occ("other content")
    if condition == "event_absent":
        value["bindings"]["net"] = f"{ENDPOINT}:evt-absent"
        value["bound_events"]["net"]["event_id"] = f"{ENDPOINT}:evt-absent"
        identify(value)
    return value


@pytest.mark.parametrize(
    "change", [{"disposition": "rejected"}, {"evidence": "partial"}], ids=["rejected", "partial"]
)
def test_record_that_could_never_qualify_changes_nothing(tmp_path, case, change):
    host, second, m1, m2 = case
    lines = [record(second, host), record(second, host, trigger="bin", **change), summary(2)]
    r2 = runs(compare(tmp_path, [host], [m1, m2], lines))[1]
    assert r2["status"] == "CONTEXT_ONLY"
    assert "provisional" not in r2


@pytest.mark.parametrize("condition", ["version_not_supplied", "incident_not_supplied", "no_version_named"])
def test_unsupplied_version_denies_its_record_and_makes_the_scope_provisional(tmp_path, case, condition):
    """Policy A and B: the record naming it earns nothing; the other record's run stays
    CONTEXT_ONLY but provisional."""
    host, second, m1, m2 = case
    if condition == "no_version_named":
        other = record(second, host, trigger="bin", incident_version=None)
    else:
        other = bad_record(second, host, condition)
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), other, summary(2)])
    r2 = runs(report)[1]
    assert (r2["status"], r2["context_records"], r2["provisional"]) == ("CONTEXT_ONLY", 1, True)
    # A supplied incident without the named version; otherwise there is no incident to name.
    reason = "RECORD_NAMED_VERSION_NOT_SUPPLIED" if condition == "version_not_supplied" else "RECORD_NOT_IN_INCIDENT"
    assert breakdown(report) == [
        ("merged", "complete", True, "CONTEXT_ONLY_PROVISIONAL"),
        ("merged", "complete", False, reason),
    ]


# Step 2: an incomplete file gives a provisional CONTEXT_ONLY and nothing that depends on C5.
INCOMPLETE = {
    "no_summary": [],
    "recording_failures": [summary(1, failures=1)],
    "count_differs": [summary(2)],
}


@pytest.mark.parametrize("tail", INCOMPLETE.values(), ids=INCOMPLETE)
def test_incomplete_file_gives_provisional_context_only_without_any_credit(tmp_path, case, tail):
    host, second, m1, m2 = case
    without = compare(tmp_path / "a", [host], [m1, m2])
    report = compare(tmp_path / "b", [host], [m1, m2], [record(second, host), *tail])
    r1, r2 = runs(report)
    assert (r2["status"], r2["provisional"], r2["detection_credit"]) == ("CONTEXT_ONLY", True, False)
    assert "RECORD_FILE_INCOMPLETE" in r2["diagnostics"]
    # The detected run is scored exactly as without records: no sharing, no edge exclusion.
    # Its precision is only labelled provisional.
    assert r1["edge_precision"].pop("provisional") is True
    assert r1 == runs(without)[0]
    # Neither detection rate moves.
    session = report["detection_rates"]["session"]
    before = without["detection_rates"]["session"]
    strict = "detection_rate_context_only_counted_as_not_detected"
    assert session[strict] == before[strict]
    excluded = dict(session["detection_rate_context_only_excluded"])
    assert excluded.pop("provisional") is True
    assert excluded.pop("provisional_context_only_runs") == 1
    assert excluded == before["detection_rate_context_only_excluded"]
    assert report["provisional_rows"] == 1
    assert (session["context_only_runs"], session["provisional_context_only_runs"]) == (1, 1)
    assert session["detected_runs"] == before["detected_runs"]
    (row,) = report["suppression_record_breakdown"]
    assert (row["reason_code"], row["uniqueness_certified"]) == ("CONTEXT_ONLY_PROVISIONAL", False)
    assert "provisional" in report["markdown"]


@pytest.mark.parametrize("tail", INCOMPLETE.values(), ids=INCOMPLETE)
def test_excluded_rate_carries_its_provisional_count(tmp_path, case, tail):
    """The excluded rate says how many provisional runs it kept in its denominator, next to
    `provisional: true`, so the rate object can be read alone. Numbers do not change."""
    host, second, m1, m2 = case
    without = compare(tmp_path / "a", [host], [m1, m2])
    report = compare(tmp_path / "b", [host], [m1, m2], [record(second, host), *tail])
    rates = report["detection_rates"]
    blocks = [rates["session"], *rates["per_scenario"].values()]
    assert report["provisional_rows"] == 1
    for block in blocks:
        excluded = block["detection_rate_context_only_excluded"]
        assert excluded["provisional"] is True
        # Equal to the block count; across the one scenario here, also to the report count.
        count = excluded["provisional_context_only_runs"]
        assert count == block["provisional_context_only_runs"]
        assert count == report["provisional_rows"]
    # Numerator and denominator are those of the run without records.
    for name, block in [("session", rates["session"]), *rates["per_scenario"].items()]:
        before = (
            without["detection_rates"]["session"]
            if name == "session"
            else without["detection_rates"]["per_scenario"][name]
        )
        got, was = block[EXCLUDED], before[EXCLUDED]
        assert (got["numerator"], got["denominator"]) == (was["numerator"], was["denominator"])


def test_excluded_rate_has_no_provisional_count_for_a_complete_file(tmp_path, case):
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), summary(1)])
    rates = report["detection_rates"]
    for block in [rates["session"], *rates["per_scenario"].values()]:
        assert "provisional_context_only_runs" not in block
        assert "provisional_context_only_runs" not in block[EXCLUDED]
        assert "provisional" not in block[EXCLUDED]


def test_complete_file_context_only_is_not_provisional(tmp_path, case):
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), summary(1)])
    r1, r2 = runs(report)
    assert "provisional" not in r2
    assert "SHARED_INCIDENT" in r1["diagnostics"]
    session = report["detection_rates"]["session"]
    assert "provisional_context_only_runs" not in session
    assert session["detection_rate_context_only_excluded"]["denominator"] == 1


# Step 1, row 8: a record whose own carried events contradict its matched_at_utc.
@pytest.mark.parametrize(
    "matched_at,carried",
    [(stamp(59), "all"), (stamp(0), "all"), (stamp(0), "one")],
    ids=["all_later_than_every_event", "all_earlier", "one_event_after_matched_at"],
)
def test_matched_time_contradicting_carried_events_is_malformed(tmp_path, case, matched_at, carried):
    host, second, m1, m2 = case
    value = with_events(record(second, host, matched_at_utc=matched_at), host)
    if carried == "one":
        del value["bound_events"]["bin"]["event"]
    compare(tmp_path, [host], [m1, m2], [value, summary(1)], expected_exit=2)


def test_matched_time_later_than_the_only_carried_event_is_not_a_contradiction(tmp_path, case):
    """The latest bound event may be one that is not carried: decided against the incident."""
    host, second, m1, m2 = case
    value = with_events(record(second, host), host)
    del value["bound_events"]["net"]["event"]
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["status"] == "CONTEXT_ONLY"


@pytest.mark.parametrize("carried", [False, True])
def test_impossible_matched_time_earns_no_credit_and_does_not_crash(tmp_path, case, carried):
    """It has the UTC-milliseconds shape but is no date: handled like any other bad form."""
    host, second, m1, m2 = case
    value = record(second, host, matched_at_utc="2026-13-45T99:00:00.000Z")
    if carried:
        value = with_events(value, host)
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"


@pytest.mark.parametrize("raw", [b"", b"\n"], ids=["empty", "one_blank_line"])
def test_killed_before_any_record(tmp_path, case, raw):
    """An empty file is incomplete. A lone blank line is not a JSON object: exit 2."""
    host, _, m1, m2 = case
    if raw:
        compare(tmp_path, [host], [m1, m2], raw=raw, expected_exit=2)
        return
    report = compare(tmp_path, [host], [m1, m2], raw=raw)
    assert report["suppression_record_input"]["records_file_complete"] is False
    assert runs(report)[1]["possible_context_repeat_reason"] == "RECORDS_INCOMPLETE"
    assert "INCOMPLETE" in report["markdown"]


def test_half_written_last_line_is_exit_2(tmp_path, case):
    """Current behaviour, pinned: invalid JSON is malformed (rev 3 section 7), even at the
    end of a file with no summary. The lab writer removes a half line when it can."""
    host, second, m1, m2 = case
    raw = (json.dumps(record(second, host)) + "\n" + '{"record_format_ver').encode()
    compare(tmp_path, [host], [m1, m2], raw=raw, expected_exit=2)


def test_incomplete_file_credit_is_one_switch(tmp_path, case, monkeypatch):
    """Pending Anas: today an incomplete file's records stay usable (CONTEXT_ONLY plus
    RECORD_FILE_INCOMPLETE). The switch withholds the credit."""
    from nexus_eval import context

    host, second, m1, m2 = case
    lines = [record(second, host)]
    assert runs(compare(tmp_path / "a", [host], [m1, m2], lines))[1]["status"] == "CONTEXT_ONLY"
    monkeypatch.setattr(context, "CREDIT_FROM_INCOMPLETE_FILE", False)
    r2 = runs(compare(tmp_path / "b", [host], [m1, m2], lines))[1]
    assert r2["status"] == "UNASSOCIATED"
    assert r2["diagnostics"][-1] == "RECORD_FILE_INCOMPLETE"
    assert r2["possible_context_repeat_reason"] == "RECORDS_INCOMPLETE"


def test_record_whose_digest_differs_from_the_published_event_does_not_tie(tmp_path, case):
    """Rev 3 section 4: the published event's digest must equal the record's."""
    host, second, m1, m2 = case
    value = record(second, host)
    value["bound_events"]["net"]["event_sha256"] = occ("another event")
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_EVENT_DIGEST_MISMATCH"


def test_record_ties_by_digest_not_by_event_id_alone(tmp_path, case):
    """Event-id membership never counts (rev 3 section 5): the incident holds the same id
    with one field changed, so the record's digest no longer matches."""
    host, second, m1, m2 = case
    lines = [record(second, host), summary(1)]
    changed = deepcopy(host)
    net = next(i for i in changed["evidence"] if i["event_id"] == bound(second)["net"]["event_id"])
    net["event"]["attributes"] = {"changed": True}
    _, r2 = runs(compare(tmp_path, [changed], [m1, m2], lines))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_EVENT_DIGEST_MISMATCH"




# --- L1 and L3 context paths (commit 5) ---

from datetime import datetime, timedelta  # noqa: E402

from test_eval_m7 import l1  # noqa: E402
from test_eval_m8 import fixture  # noqa: E402

TIME_FIELDS = {
    "timestamp_utc", "process_start_time_utc", "start_time_utc", "end_time_utc",
    "first_seen_utc", "last_seen_utc", "start_utc", "end_utc", "observed_at_utc",
    "matched_at_utc",
}


def shifted(value, ids, pids, seconds, port_delta):
    """SYNTHETIC: a copy for a second run. Renames process and event IDs (`ids`), maps PIDs
    (`pids`, also parent PIDs), moves every time by `seconds` and source ports by
    `port_delta`. Values not named in the maps are kept, e.g. a shared interpreter."""
    if isinstance(value, list):
        return [shifted(v, ids, pids, seconds, port_delta) for v in value]
    if isinstance(value, str):
        return ids.get(value, value)
    if not isinstance(value, dict):
        return value
    result = {}
    for key, item in value.items():
        if key in TIME_FIELDS and isinstance(item, str):
            moment = datetime.fromisoformat(item.replace("Z", "+00:00")) + timedelta(seconds=seconds)
            item = moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")
        elif key in ("pid", "ppid", "parent_pid") and isinstance(item, int):
            item = pids.get(item, item)
        elif key == "src_port" and isinstance(item, int):
            item += port_delta
        elif key == "connection_id":
            item += "-2"
        else:
            item = shifted(item, ids, pids, seconds, port_delta)
        result[key] = item
    return result


def l1_second_run():
    """SYNTHETIC L1 repeat: the fixture's shell, reader and client copied 30 s later under
    the SAME interpreter (py01), added to the fixture incident as context (control 14)."""
    incident, m1 = l1()
    ids = {f"linux-vm-01:exec-{name}01": f"linux-vm-01:exec-{name}02" for name in ("bash", "cat", "curl")}
    ids |= {f"linux-vm-01:evt-00000000000{n}": f"linux-vm-01:evt-00000000010{n}" for n in range(2, 8)}
    pids = {4211: 4221, 4212: 4222, 4215: 4225}
    copy = lambda items: shifted(items, ids, pids, 30, 100)  # noqa: E731
    renamed = set(ids.values())
    nodes = [n for n in copy(incident["process_nodes"]) if n["process_instance_id"] in renamed]
    evidence = [e for e in copy(incident["evidence"]) if e["event_id"] in renamed]
    for item in evidence:
        item["role"] = "context"
    relationships = [
        r for r in copy(incident["relationships"]) if set(r["evidence_event_ids"]) <= renamed
    ]
    host = deepcopy(incident)
    host["process_nodes"] += nodes
    host["evidence"] += evidence
    host["relationships"] += relationships
    host["connections"] += copy(incident["connections"])
    m2 = copy(m1)
    m2["steps"][0]["observed_at_utc"] = m2["start_utc"]  # the interpreter, still running
    bindings = {
        step: ids.get(ref, ref) for step, ref in incident["rule_matches"][0]["bindings"].items()
    }
    events = {item["event_id"]: item["event"] for item in host["evidence"]}
    value = {
        "record_format_version": "1.0",
        "occurrence_id": None,
        "producer": PRODUCER,
        "endpoint_id": "linux-vm-01",
        "os": "linux",
        "rule_id": "NX-LIN-001",
        "rule_version": "1.0",
        "root_process_instance_id": host["root_process_instance_id"],
        "counting_process_instance_id": None,
        "trigger_event_id": bindings["net"],
        "matched_at_utc": events[bindings["net"]]["timestamp_utc"],
        "bindings": bindings,
        "bound_events": digests({step: events[ref] for step, ref in bindings.items()}),
        "disposition": "merged",
        "reason": None,
        "incident_id": host["incident_id"],
        "incident_version": host["incident_version"],
        "evidence": "complete",
        "already_represented": False,
    }
    return host, m1, m2, identify(value)


def test_l1_record_reusing_r1s_matched_interpreter_is_context_only(tmp_path):
    """Control 14: interp is R1's matched start (reused); shell, read and net are R2's
    context events. The record is valid, R2 is CONTEXT_ONLY, R1 is unchanged."""
    host, m1, m2, value = l1_second_run()
    plain = runs(compare(tmp_path / "a", [host], [m1, m2]))
    assert plain[1]["status"] == "UNASSOCIATED"
    r1, r2 = runs(compare(tmp_path / "b", [host], [m1, m2], [value, summary(1)]))
    only_sharing_changed(r1, plain[0])  # commit 5: R2's 4 proven edges leave R1's precision
    assert r1["status"] == "EVALUATED"
    assert (r1["edge_precision"]["excluded_edges"], r1["edge_precision"]["denominator"]) == (4, 6)
    assert r2["status"] == "CONTEXT_ONLY"
    assert r2["context_tie"] == [
        {
            "occurrence_id": value["occurrence_id"],
            "checked_version": 1,
            "context_steps": ["net", "read", "shell"],
            "reused_matched_steps": ["interp"],
        }
    ]


def test_l1_record_with_broken_lineage_is_not_tied(tmp_path):
    """Control 3: R2's shell is no longer a descendant of interp, so C3 fails at lineage."""
    host, m1, m2, value = l1_second_run()
    for relationship in host["relationships"]:
        if relationship["to"] == "linux-vm-01:exec-bash02":
            relationship["from"] = "linux-vm-01:exec-systemd-user"
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"


def l3_second_run():
    """SYNTHETIC L3 repeat: the M8 scanner copied 30 s later as another process (m8b, PID
    901), its events added to the fixture incident as context."""
    incident, m1 = fixture("L3")
    ids = {f"{ENDPOINT}:m8": f"{ENDPOINT}:m8b"}
    ids |= {
        item["event_id"]: item["event_id"].replace("evt-0", "evt-b") for item in incident["evidence"]
    }
    copy = lambda items: shifted(items, ids, {900: 901}, 30, 100)  # noqa: E731
    second = as_context(copy(incident))
    host = deepcopy(incident)
    for name in ("process_nodes", "relationships", "evidence", "connections"):
        host[name] += second[name]
    match = copy(incident["rule_matches"][0])
    events = {item["event_id"]: item["event"] for item in host["evidence"]}
    trigger = max(match["bindings"].values(), key=lambda ref: events[ref]["timestamp_utc"])
    value = {
        "record_format_version": "1.0",
        "occurrence_id": None,
        "producer": PRODUCER,
        "endpoint_id": ENDPOINT,
        "os": "linux",
        "rule_id": "NX-LIN-002",
        "rule_version": match["rule_version"],
        "root_process_instance_id": host["root_process_instance_id"],
        "counting_process_instance_id": f"{ENDPOINT}:m8b",
        "trigger_event_id": trigger,
        "matched_at_utc": match["matched_at_utc"],
        "bindings": match["bindings"],
        "bound_events": digests({step: events[ref] for step, ref in match["bindings"].items()}),
        "disposition": "merged",
        "reason": None,
        "incident_id": host["incident_id"],
        "incident_version": host["incident_version"],
        "evidence": "complete",
        "already_represented": False,
    }
    return host, m1, copy(m1), identify(value)


def test_l3_record_of_another_scanner_process_is_context_only(tmp_path):
    host, m1, m2, value = l3_second_run()
    r1, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r1["status"] == "EVALUATED"
    assert r2["status"] == "CONTEXT_ONLY"
    assert r2["context_records"] == 1


@pytest.mark.parametrize(
    "counting", [f"{ENDPOINT}:m8", f"{ENDPOINT}:elsewhere"]  # R1's process; no such process
)
def test_l3_record_whose_counting_process_is_not_the_bound_process_is_not_tied(tmp_path, counting):
    """§6 C3: counting_process_instance_id must equal every bound event's process and the
    process verified for R2's workload."""
    host, m1, m2, value = l3_second_run()
    value["counting_process_instance_id"] = counting
    identify(value)
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"


def test_l3_threshold_record_without_counting_process_earns_no_credit(tmp_path):
    """Rev 3: a null counting process is a well-formed value; for a threshold rule it
    cannot tie (no credit, exit 0). A missing key is malformed (see the malformed tests)."""
    host, m1, m2, value = l3_second_run()
    value["counting_process_instance_id"] = None
    identify(value)
    _, r2 = runs(compare(tmp_path, [host], [m1, m2], [value, summary(1)]))
    assert r2["status"] == "UNASSOCIATED"
    assert r2["possible_context_repeat_reason"] == "RECORD_NOT_TIED"


# --- context_reconstruction and R1's precision (commit 5; controls 12, 13) ---


def test_context_reconstruction_is_informational_and_rates_ignore_it(tmp_path, case):
    """Control 12: R2's context recall is 1.0, but its top-level figures stay N/A, and the
    rates count only EVALUATED runs."""
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), summary(1)])
    _, r2 = runs(report)
    block = r2["context_reconstruction"]
    assert block["incident"]["incident_id"] == host["incident_id"]
    assert block["process_recall"]["value"] == 1.0
    assert block["expected_edge_coverage"]["value"] == 1.0
    assert block["sharing_runs"] == ["0.json", "1.json"]
    assert r2["process_recall"]["value"] is None
    assert r2["edge_precision"]["denominator"] == 0
    assert r2["expected_edge_coverage"]["value"] is None
    session = report["detection_rates"]["session"]
    assert session["detected_runs"] == 1
    assert "Context reconstruction (informational, never counted): recall 1/1" in report["markdown"]


def test_edges_cross_between_detected_and_context_runs_only_when_proven(tmp_path, case):
    """Control 13: R1's correct edge leaves R2's context precision; an R2 edge incorrect
    against R2 stays in R1's precision as UNVERIFIABLE (not excluded)."""
    host, second, m1, m2 = case
    wrong = next(
        r for r in host["relationships"]
        if r["type"] == "CONNECTED_TO" and r["from"].endswith("m7-2")
    )
    wrong["to"] = "net:192.168.20.10:9999/TCP"
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), summary(1)])
    r1, r2 = runs(report)
    block = r2["context_reconstruction"]
    assert [e["relationship_index"] for e in block["edges_attributed_to_other_runs"]] == [
        next(e["relationship_index"] for e in r1["relationships"] if e["classification"] == "VERIFIED_CORRECT")
    ]
    mine = next(e for e in block["relationships"] if e["to"] == wrong["to"])
    assert mine["classification"] == "VERIFIED_INCORRECT"
    in_r1 = next(e for e in r1["relationships"] if e["to"] == wrong["to"])
    assert in_r1["classification"] == "UNVERIFIABLE"
    assert "edges_attributed_to_other_runs" not in r1
    assert "EDGE_VERDICTS_DIFFER_ACROSS_RUNS" not in r1["diagnostics"]


def test_without_a_context_only_run_r1_is_scored_alone(tmp_path, case):
    """A failed record (here: rejected) never adds R2 to R1's sharing runs."""
    host, second, m1, m2 = case
    plain = runs(compare(tmp_path / "a", [host], [m1, m2]))
    lines = [record(second, host, disposition="rejected"), summary(1)]
    r1, _ = runs(compare(tmp_path / "b", [host], [m1, m2], lines))
    assert r1 == plain[0]


def test_l3_second_process_whose_detection_is_not_supplied_is_a_miss(tmp_path):
    """§6 control 7: two scanner processes; R2's own fresh match is in no supplied
    incident, and there is no record. R2 is missed, never CONTEXT_ONLY."""
    first, m1 = fixture("L3")
    _, _, m2, _ = l3_second_run()
    report = compare(tmp_path, [first], [m1, m2], [summary(0)])
    r1, r2 = runs(report)
    assert r1["status"] == "EVALUATED"
    assert r2["status"] in ("MISSING_INCIDENT", "UNASSOCIATED")
    assert r2["status"] != "CONTEXT_ONLY"
    strict = report["detection_rates"]["session"]["detection_rate_context_only_counted_as_not_detected"]
    assert (strict["numerator"], strict["denominator"]) == (1, 2)


# --- Final trust policy: an unverifiable record makes its endpoint and rule provisional ---

COULD, ASSUMED = "COULD_HAVE_CLAIMED_CREDIT", "ASSUMED_POSSIBLY_CREDITING"
STRICT = "detection_rate_context_only_counted_as_not_detected"
EXCLUDED = "detection_rate_context_only_excluded"


def unverifiable(second, host, condition):
    """A second record (other trigger) that M7 cannot verify."""
    if condition == "matched_time":
        return record(second, host, trigger="bin", matched_at_utc=stamp(59))
    if condition == "trigger_unbound":
        return record(second, host, trigger_event_id=f"{ENDPOINT}:evt-unknown")
    if condition == "counting_process":
        return record(second, host, trigger="bin", counting_process_instance_id=f"{ENDPOINT}:m7-2")
    if condition == "binding_check":  # the two steps name each other's events
        value = record(second, host, trigger="bin")
        for name in ("bindings", "bound_events"):
            value[name] = {"bin": value[name]["net"], "net": value[name]["bin"]}
        return identify(value)
    if condition == "no_version_named":
        return record(second, host, trigger="bin", incident_version=None)
    if condition == "other_format_rejected":  # its disposition cannot be relied on
        return record(second, host, trigger="bin", record_format_version="2.0", disposition="rejected")
    return bad_record(second, host, condition)


UNVERIFIABLE_CASES = [
    ("record_format_version", "RECORD_VALUE_UNKNOWN", ASSUMED),
    ("other_format_rejected", "RECORD_VALUE_UNKNOWN", ASSUMED),
    ("disposition", "RECORD_VALUE_UNKNOWN", ASSUMED),
    ("evidence", "RECORD_VALUE_UNKNOWN", ASSUMED),
    ("rule", "RECORD_RULE_UNKNOWN", COULD),
    ("digest", "RECORD_EVENT_DIGEST_MISMATCH", COULD),
    ("event_absent", "RECORD_VERSION_LACKS_EVIDENCE", COULD),
    ("root", "RECORD_ROOT_CONTRADICTS_INCIDENT", COULD),
    ("version_not_supplied", "RECORD_NAMED_VERSION_NOT_SUPPLIED", COULD),
    ("incident_not_supplied", "RECORD_NOT_IN_INCIDENT", COULD),
    ("no_version_named", "RECORD_NOT_IN_INCIDENT", COULD),
    ("matched_time", "RECORD_NOT_TIED", COULD),
    ("trigger_unbound", "RECORD_NOT_TIED", COULD),
    ("counting_process", "RECORD_NOT_TIED", COULD),
    ("binding_check", "RECORD_NOT_TIED", COULD),
]


@pytest.mark.parametrize("condition,reason,effect", UNVERIFIABLE_CASES, ids=[c[0] for c in UNVERIFIABLE_CASES])
def test_unverifiable_record_earns_nothing_and_makes_its_scope_provisional(tmp_path, case, condition, reason, effect):
    host, second, m1, m2 = case
    plain = compare(tmp_path / "plain", [host], [m1, m2])
    alone = compare(tmp_path / "alone", [host], [m1, m2], [record(second, host), summary(1)])
    lines = [record(second, host), unverifiable(second, host, condition), summary(2)]
    report = compare(tmp_path / "both", [host], [m1, m2], lines)
    # (a) no credit, an explicit reason; (f) says so when it had to assume.
    good, bad = report["suppression_record_breakdown"]
    assert (bad["credit"], bad["reason_code"], bad["uniqueness_effect"]) == (False, reason, effect)
    assert ("treated as possibly crediting" in bad.get("reason_detail", "")) is (effect == ASSUMED)
    # (b) the other record's run stays CONTEXT_ONLY, provisional, and says why.
    r1, r2 = runs(report)
    assert (r2["status"], r2["provisional"], r2["detection_credit"]) == ("CONTEXT_ONLY", True, False)
    assert r2["diagnostics"] == ["RUN_REPRESENTED_AS_CONTEXT", "UNVERIFIABLE_RECORD_IN_SCOPE"]
    assert r2["unverifiable_records_in_scope"] == [
        {"line": 2, "occurrence_id": bad["occurrence_id"], "reason_code": reason, "uniqueness_effect": effect}
    ]
    assert (good["credit"], good["reason_code"], good["uniqueness_certified"]) == (True, "CONTEXT_ONLY_PROVISIONAL", False)
    # The detected run is scored as without records; only the label is added.
    assert r1["edge_precision"].pop("provisional") is True
    assert r1 == runs(plain)[0]
    # (g) the headline rate is identical with and without the unverifiable record.
    session, before = report["detection_rates"]["session"], alone["detection_rates"]["session"]
    assert session[STRICT] == before[STRICT] == plain["detection_rates"]["session"][STRICT]
    assert report["suppression_record_input"]["unverifiable_records"] == 1
    assert "records_file_trusted" not in report["suppression_record_input"]


NO_EFFECT = {
    "rejected": {"disposition": "rejected"},
    "promoted": {"disposition": "promoted"},
    "dropped_capacity": {"disposition": "dropped_capacity"},
    "unsupported": {"disposition": "unsupported"},
    "partial": {"evidence": "partial"},
    "none": {"evidence": "none"},
    "no_evidence_value": {"evidence": None},
    "rejected_unknown_rule": {"disposition": "rejected", "rule_version": "9.9"},
    "rejected_unknown_evidence": {"disposition": "rejected", "evidence": "most"},
    "partial_unknown_disposition": {"disposition": "archived", "evidence": "partial"},
    "partial_other_root": {"evidence": "partial", "root_process_instance_id": f"{ENDPOINT}:m7-2"},
    "partial_version_not_supplied": {"evidence": "partial", "version": 7},
}


@pytest.mark.parametrize("change", NO_EFFECT.values(), ids=NO_EFFECT)
def test_record_that_could_never_place_context_changes_no_other_row(tmp_path, case, change):
    """(e) Policy C."""
    host, second, m1, m2 = case
    alone = compare(tmp_path / "alone", [host], [m1, m2], [record(second, host), summary(1)])
    lines = [record(second, host), record(second, host, trigger="bin", **change), summary(2)]
    report = compare(tmp_path / "both", [host], [m1, m2], lines)
    assert report["runs"] == [
        row | ({"suppression_records": new["suppression_records"]} if "suppression_records" in row else {})
        for row, new in zip(alone["runs"], report["runs"], strict=True)
    ]
    assert report["detection_rates"] == alone["detection_rates"]
    assert report["provisional_rows"] == 0
    assert "uniqueness_effect" not in report["suppression_record_breakdown"][1]


def on_endpoint(value, name):
    return json.loads(json.dumps(value).replace(ENDPOINT, name))


def test_other_endpoint_with_the_same_rule_stays_certified(tmp_path, case):
    """(d) Policy D."""
    host, second, m1, m2 = case
    far_host, far_second, far_m1, far_m2 = (on_endpoint(v, "linux-vm-02") for v in case)
    lines = [
        record(second, host),
        record(far_second, far_host, endpoint_id="linux-vm-02"),
        unverifiable(second, host, "digest"),
        summary(3),
    ]
    report = compare(tmp_path, [host, far_host], [m1, m2, far_m1, far_m2], lines)
    rows = by_manifest(report)
    assert [rows[f"{i}.json"]["status"] for i in (1, 3)] == ["CONTEXT_ONLY"] * 2
    assert rows["1.json"]["provisional"] is True
    assert "provisional" not in rows["3.json"]
    assert rows["0.json"]["edge_precision"]["provisional"] is True
    assert "provisional" not in rows["2.json"]["edge_precision"]
    assert rows["2.json"]["sharing_runs"] == ["2.json", "3.json"]
    assert report["provisional_rows"] == 1


def test_other_rule_on_the_same_endpoint_stays_certified(tmp_path, case):
    """(c) Policy D: the L2 (NX-LIN-003) record is bad; the L3 (NX-LIN-002) row is not."""
    host, second, m1, m2 = case
    l3_host, l3_m1, l3_m2, l3_record = l3_second_run()
    lines = [record(second, host), l3_record, unverifiable(second, host, "digest"), summary(3)]
    report = compare(tmp_path, [host, l3_host], [m1, m2, l3_m1, l3_m2], lines)
    rows = by_manifest(report)
    assert [rows[f"{i}.json"]["status"] for i in (1, 3)] == ["CONTEXT_ONLY"] * 2
    assert rows["1.json"]["provisional"] is True
    assert "provisional" not in rows["3.json"]
    assert "provisional" not in rows["2.json"]["edge_precision"]
    scenarios = report["detection_rates"]["per_scenario"]
    assert scenarios["L2"][EXCLUDED]["provisional"] is True
    assert "provisional" not in scenarios["L3"][EXCLUDED]
    assert report["provisional_rows"] == 1


def test_provisional_rows_label_the_dependent_figures(tmp_path, case):
    """(h) One calculation: the provisional run stays in the denominator and does not share
    the incident; the figures that depend on it are labelled."""
    host, second, m1, m2 = case
    alone = compare(tmp_path / "alone", [host], [m1, m2], [record(second, host), summary(1)])
    lines = [record(second, host), unverifiable(second, host, "digest"), summary(2)]
    report = compare(tmp_path / "both", [host], [m1, m2], lines)
    certified, session = alone["detection_rates"]["session"], report["detection_rates"]["session"]
    assert (certified[EXCLUDED]["numerator"], certified[EXCLUDED]["denominator"]) == (1, 1)
    assert (session[EXCLUDED]["numerator"], session[EXCLUDED]["denominator"]) == (1, 2)
    assert session[EXCLUDED]["provisional"] is True
    assert "provisional" not in session[STRICT] and "provisional" not in certified[EXCLUDED]
    assert (session["provisional_context_only_runs"], report["provisional_rows"], alone["provisional_rows"]) == (1, 1, 0)
    r1, r2 = runs(report)
    assert r1["edge_precision"]["provisional"] is True
    assert "sharing_runs" not in r1 and "sharing_runs" not in r2["context_reconstruction"]
    assert "provisional" not in runs(alone)[0]["edge_precision"]
    text = report["markdown"]
    assert "Provisional rows: 1." in text
    assert "with context-only runs excluded (informational, provisional)" in text
    assert "N/A (1/2) (provisional)" in text  # R1's precision cell
    plain_text = text.replace("\\_", "_")  # undo the Markdown escaping
    assert "UNVERIFIABLE_RECORD_IN_SCOPE" in plain_text and "COULD_HAVE_CLAIMED_CREDIT" in plain_text
    assert "Provisional rows: 0." in alone["markdown"]
    assert "(provisional)" not in alone["markdown"]


def test_unverifiable_record_without_a_context_row_labels_nothing(tmp_path, case):
    host, second, m1, m2 = case
    plain = compare(tmp_path / "plain", [host], [m1, m2])
    report = compare(tmp_path / "bad", [host], [m1, m2], [unverifiable(second, host, "digest"), summary(1)])
    assert runs(report)[0] == runs(plain)[0]
    assert report["detection_rates"]["session"][EXCLUDED] == plain["detection_rates"]["session"][EXCLUDED]
    assert report["provisional_rows"] == 0


def test_later_version_is_never_used_instead_of_the_named_one(tmp_path, case):
    """(i) Version 2 holds every bound event, but the record names version 1."""
    host, second, m1, m2 = case
    later = deepcopy(host) | {"incident_version": 2}
    report = compare(tmp_path, [later], [m1, m2], [record(second, host, version=1), summary(1)])
    assert runs(report)[1]["status"] != "CONTEXT_ONLY"
    assert breakdown(report) == [("merged", "complete", False, "RECORD_NAMED_VERSION_NOT_SUPPLIED")]


# Revision 3, section 6a, class 5: optional diagnostic fields. A wrong JSON TYPE is class 1
# (exit 2). A wrong VALUE is not an error, earns no credit, and never makes anything provisional.
@pytest.mark.parametrize(
    "path,new",
    [
        (("reason",), 5),
        (("reason",), ["text"]),
        (("reason",), True),
        (("producer", "package"), 1),
        (("producer", "package"), None),
        (("producer", "git_sha"), 1),
        (("producer", "git_sha"), None),
        (("producer", "git_sha"), ["a"]),
        (("already_represented",), 1),
        (("already_represented",), 0),
        (("already_represented",), "false"),
    ],
    ids=lambda value: str(value),
)
def test_wrong_json_type_of_a_diagnostic_field_is_exit_2(tmp_path, case, path, new):
    host, second, m1, m2 = case
    value = edit(record(second, host), path, new)
    compare(tmp_path, [host], [m1, m2], [value, summary(1)], expected_exit=2)


def without_file_hash(value):
    """`value` without any record-file SHA-256 (it differs when any byte of the file does)."""
    if isinstance(value, dict):
        return {k: without_file_hash(v) for k, v in value.items() if k != "sha256"}
    if isinstance(value, list):
        return [without_file_hash(v) for v in value]
    return value


WRONG_VALUES = {
    "reason_501_chars": {"reason": "r" * 501},
    "reason_5000_chars": {"reason": "r" * 5000},
    "reason_on_merged": {"reason": "merged records carry no reason"},
    "empty_reason": {"reason": ""},
    "git_sha_not_hex": {"producer": PRODUCER | {"git_sha": "not-a-sha"}},
    "git_sha_uppercase_40": {"producer": PRODUCER | {"git_sha": "A" * 40}},
    "git_sha_39": {"producer": PRODUCER | {"git_sha": "a" * 39}},
    "package_empty": {"producer": PRODUCER | {"package": ""}},
    "already_represented_true": {"already_represented": True},
    "already_represented_null": {"already_represented": None},
}


@pytest.mark.parametrize("change", WRONG_VALUES.values(), ids=WRONG_VALUES)
def test_wrong_value_of_a_diagnostic_field_is_no_error_and_changes_nothing(tmp_path, case, change):
    host, second, m1, m2 = case
    plain = compare(tmp_path / "plain", [host], [m1, m2], [record(second, host), summary(1)])
    report = compare(tmp_path / "odd", [host], [m1, m2], [record(second, host, **change), summary(1)])
    assert without_file_hash(report["runs"]) == without_file_hash(plain["runs"])
    assert report["detection_rates"] == plain["detection_rates"]
    assert report["provisional_rows"] == 0
    assert breakdown(report) == breakdown(plain) == [("merged", "complete", True, "CONTEXT_ONLY_CREDIT")]


@pytest.mark.parametrize("disposition,evidence", [("rejected", "none"), ("promoted", "none")])
def test_wrong_values_earn_no_credit_and_make_nothing_provisional(tmp_path, case, disposition, evidence):
    """A record that earns nothing anyway stays harmless with odd diagnostics, and does not
    turn the other record's run provisional."""
    host, second, m1, m2 = case
    odd = {"reason": "r" * 5000, "producer": PRODUCER | {"git_sha": "zz"}, "already_represented": True}
    other = record(second, host, trigger="bin", disposition=disposition, evidence=evidence, **odd)
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), other, summary(2)])
    assert [row[2] for row in breakdown(report)] == [True, False]
    assert runs(report)[1]["status"] == "CONTEXT_ONLY"
    assert "provisional" not in runs(report)[1]
    assert report["provisional_rows"] == 0


NASTY = "line1\nline2\r\x1b[31mred\x1b]0;title\x07\x00" + chr(0x2028) + chr(0x202E) + "| `x` <b>" + "A" * 5000


def control_free(text):
    return all(ch == "\n" or ch.isprintable() for ch in text)


def test_reason_is_shown_as_escaped_length_limited_untrusted_text(tmp_path, case):
    host, second, m1, m2 = case
    value = record(second, host, trigger="bin", disposition="rejected", evidence="none", reason=NASTY)
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), value, summary(2)])
    shown = report["suppression_record_breakdown"][1]["core_reason"]
    assert control_free(shown) and "\n" not in shown
    assert "\\n" in shown and "\\x1b" in shown and "\\x00" in shown and "\\u2028" in shown
    assert len(shown) <= 300 and shown.endswith(f"... [{len(NASTY)} chars]")  # limited, says the true length
    # The Markdown report: one table row, no raw control characters, no raw markup.
    assert control_free(report["markdown"])
    (row,) = [line for line in report["markdown"].splitlines() if line.startswith("| 2 |")]
    assert len(row) < 800 and "<b>" not in row and "AAAAAAAAAA" in row
    assert " " not in report["markdown"] and "\x1b" not in report["markdown"]


def test_producer_fields_are_shown_as_escaped_length_limited_untrusted_text(tmp_path, case):
    host, second, m1, m2 = case
    producer = {"package": "p\nq\x1b[0m" + "B" * 5000, "version": "0", "git_sha": "g\x07" + "C" * 5000}
    report = compare(tmp_path, [host], [m1, m2], [record(second, host, producer=producer), summary(1)])
    shown = report["suppression_record_breakdown"][0]["core_producer"]
    assert set(shown) == {"package", "git_sha"}
    for text in shown.values():
        assert control_free(text) and len(text) <= 300
    assert control_free(report["markdown"])


def test_absent_reason_shows_nothing(tmp_path, case):
    host, second, m1, m2 = case
    report = compare(tmp_path, [host], [m1, m2], [record(second, host), summary(1)])
    assert "core_reason" not in report["suppression_record_breakdown"][0]


def test_other_untrusted_record_text_is_escaped_and_limited_too(tmp_path, case):
    host, second, m1, m2 = case
    value = record(second, host, disposition="x\x1b[2J" + "D" * 5000, rule_id="NX " + "E" * 5000)
    report = compare(tmp_path, [host], [m1, m2], [value, summary(1)])
    assert control_free(report["markdown"])
    (row,) = [line for line in report["markdown"].splitlines() if line.startswith("| 1 |")]
    assert len(row) < 1200


# Step 3: a non-fatal count of diagnostic-field oddities. It is only a count: never credit,
# never provisional, never part of the file's completeness.
def test_diagnostic_field_oddities_are_counted_not_acted_on(tmp_path, case):
    host, second, m1, m2 = case
    plain = compare(tmp_path / "plain", [host], [m1, m2], [record(second, host), summary(1)])
    assert "diagnostic_field_oddities" not in plain["suppression_record_input"]
    assert "oddities" not in plain["markdown"]
    lines = [
        # too long and not for a merged record; git_sha neither 40 hex nor "unknown"
        record(second, host, reason="r" * 501, producer=PRODUCER | {"git_sha": "x"}),
        # promoted: already_represented is null when expected
        record(second, host, trigger="bin", disposition="promoted", incident_id=None, incident_version=None,
               evidence="none", already_represented=True),
        summary(2),
    ]
    report = compare(tmp_path / "odd", [host], [m1, m2], lines)
    seen = report["suppression_record_input"]
    assert seen["diagnostic_field_oddities"] == {"records": 2, "reason": 1, "git_sha": 1, "already_represented": 1}
    assert seen["records_file_complete"] is True
    assert report["provisional_rows"] == 0
    assert runs(report)[1]["status"] == "CONTEXT_ONLY"
    assert "diagnostic field oddities" in report["markdown"]
