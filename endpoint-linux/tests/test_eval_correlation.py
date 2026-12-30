"""Offline network-to-host correlation evaluation (docs/07 section 2.3).

All inputs here are SYNTHETIC: the contract fixture view, incidents built by Core from
synthetic events, and hand-written gateway records and correlation rows. None is a
live, lab or integration result.
"""

import json
import re
from copy import deepcopy
from datetime import timedelta
from pathlib import Path

import pytest
from compare_golden import CASES, DIGESTS, report_digests
from nexus_endpoint_core import ProcessGraph, RuleEngine, load_rules
from nexus_endpoint_core.incident import IncidentBuilder
from nexus_eval.__main__ import main
from nexus_eval.correlation import gateway_tuple
from nexus_eval.inputs import utc
from test_eval_m7 import I1, I2, l3_chain, l3_incident, merged
from test_eval_m8 import ENDPOINT, fixture, stamp

from nexus_contracts import GatewayConnection, HostEvent

ROOT = Path(__file__).resolve().parents[2]
VIEW = ROOT / "contracts/fixtures/server_incident_view_linux_l1.json"
L1_MANIFEST = Path(__file__).parent / "data/eval/l1-synthetic-manifest.json"
GOLDEN = json.loads(DIGESTS.read_text())


# ------------------------------------------------------------ compare unchanged


@pytest.mark.parametrize("name", CASES)
def test_compare_reports_match_ada429f_digests(tmp_path, name):
    """compare output is byte-identical to unmodified origin/main (ada429f): the
    stored SHA-256 digests were computed by that tree (see compare_golden.py)."""
    assert report_digests(name, ROOT, tmp_path) == GOLDEN["cases"][name]


def test_golden_digests_cover_every_case():
    assert GOLDEN["generated_from"] == "ada429f072453cb0c32aeb7427ccfd5e57d7a1af"
    assert sorted(GOLDEN["cases"]) == sorted(CASES)


# ------------------------------------------------------------ helpers


def l1_view():
    return json.loads(VIEW.read_text())


def l1_manifest():
    return json.loads(L1_MANIFEST.read_text())


def later(timestamp, ms):
    moment = utc(timestamp) + timedelta(milliseconds=ms)
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def gateway_for(conn, gateway_id, first_seen=None):
    return {
        "gateway_connection_id": gateway_id,
        "protocol": conn["protocol"],
        "orig_src_ip": conn["src_ip"],
        "orig_src_port": conn["src_port"],
        "orig_dst_ip": conn["dst_ip"],
        "orig_dst_port": conn["dst_port"],
        "first_seen_utc": first_seen or later(conn["first_seen_utc"], 12),
        "state": "closed",
        "scope": "routed",
        "src_endpoint_id": ENDPOINT,
    }


def matched_view(incident, states=None, skip=()):
    """A synthetic view: every incident connection matched to a gateway record whose
    tuple is the incident's and whose first-seen time is 12 ms later, unless `states`
    gives another state for a connection_id. Connections in `skip` get no row."""
    states = states or {}
    correlations, evidence = [], []
    for conn in incident["connections"]:
        cid = conn["connection_id"]
        if cid in skip:
            continue
        state = states.get(cid, "matched")
        row = {"connection_id": cid, "state": state, "candidates": []}
        if state == "matched":
            gw = gateway_for(conn, f"gw:{cid}")
            row |= {
                "gateway_connection_id": gw["gateway_connection_id"],
                "score": 2.5,
                "basis": "observed",
            }
            evidence.append({"gateway_connection": gw, "flows": []})
        if state == "ambiguous":
            row["candidates"] = [
                {"gateway_connection_id": f"gw:{cid}:a", "score": 2.0},
                {"gateway_connection_id": f"gw:{cid}:b", "score": 2.0},
            ]
        correlations.append(row)
    return {
        "incident": incident,
        "server": {
            "received_at_utc": later(incident["detected_at_utc"], 500),
            "correlations": correlations,
            "network_evidence": evidence,
            "enrichment": [],
            "response_history": [],
            "network_alert_ids": [],
        },
    }


def corr(tmp_path, views, manifests, tolerance="2.0", expected_exit=0, name="r"):
    """Run the CLI. `views` is a list of views written to one file, or a dict
    {filename: content} written into a directory."""
    work = tmp_path / name
    work.mkdir()
    if isinstance(views, dict):
        target = work / "views"
        target.mkdir()
        for filename, content in views.items():
            (target / filename).write_text(json.dumps(content))
    else:
        target = work / "views.json"
        target.write_text(views if isinstance(views, str) else json.dumps(views))
    mdir = work / "manifests"
    mdir.mkdir()
    for index, item in enumerate(
        manifests if isinstance(manifests, list) else [manifests]
    ):
        (mdir / f"{index}.json").write_text(json.dumps(item))
    args = [
        "correlation",
        "--views",
        str(target),
        "--manifests",
        str(mdir),
        "--time-tolerance-seconds",
        tolerance,
        "--out",
        str(work / "c.md"),
        "--json-out",
        str(work / "c.json"),
        "--provenance",
        "synthetic",
    ]
    assert main(args) == expected_exit
    if expected_exit:
        return None
    report = json.loads((work / "c.json").read_text())
    report["_md"] = (work / "c.md").read_text()
    return report


def ratio(data):
    return (data["numerator"], data["denominator"], data["value"])


def outcomes(report, run=0):
    return {k: v for k, v in report["runs"][run]["figures"]["outcomes"].items() if v}


def verdicts(report, run=0):
    return {
        k: v
        for k, v in report["runs"][run]["figures"]["precision_verdicts"].items()
        if v
    }


def core_versions(binary, connects, checkpoints, incident_id):
    """SYNTHETIC: incident versions built by Core from one process start and the given
    network_connect events (seconds, src_port, dst_port), frozen and acknowledged after
    each checkpoint count of connects."""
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
    rules = load_rules(ROOT / "contracts/rules", strict=True)
    graph, engine = ProcessGraph(), RuleEngine(rules, endpoint_id=ENDPOINT)
    builder = IncidentBuilder(engine, os="linux", id_factory=lambda _: incident_id)
    events = [start] + [
        start
        | {
            "event_type": "network_connect",
            "event_id": f"{ENDPOINT}:evt-{n:012x}",
            "timestamp_utc": stamp(t),
            "network": {
                "protocol": "TCP",
                "direction": "outbound",
                "src_ip": "192.168.10.10",
                "src_port": sport,
                "dst_ip": "192.168.20.10",
                "dst_port": dport,
            },
        }
        for n, (t, sport, dport) in enumerate(connects, 1)
    ]
    versions = []
    for count, raw in enumerate(events):
        event = HostEvent.model_validate(raw)
        graph.apply(event)
        builder.process(graph, event, engine.evaluate(graph, event))
        if count in checkpoints:
            for pending in builder.flush():
                builder.ack(pending)
                versions.append(pending.to_dict())
    return versions


L3_CONNECTS = [(n / 5, 50000 + n, 9099 + n) for n in range(1, 31)]


# ------------------------------------------------------------ L1 basics


def test_l1_fixture_view_matches_and_agrees(tmp_path):
    report = corr(tmp_path, [l1_view()], l1_manifest())
    run = report["runs"][0]
    assert report["report_kind"] == "correlation"
    assert report["status"] == "COMPLETED"
    assert report["provenance"] == {
        "caller_declared": "synthetic",
        "acquisition_verified": False,
    }
    assert run["status"] == "EVALUATED"
    assert ratio(run["figures"]["coverage"]) == (1, 1, 1.0)
    assert ratio(run["figures"]["precision"]) == (1, 1, 1.0)
    assert ratio(run["figures"]["ambiguity_rate"]) == (0, 1, 0.0)
    assert run["expected"][0]["precision"]["verdict"] == "AGREES"
    assert run["incidents"][0]["clock_offset_applied_ms"] == 0.0
    assert (
        report["pending_time"]
        == report["end_to_end_latency"]
        == {"status": "NOT_MEASURED"}
    )
    assert report["parameters"] == {"time_tolerance_seconds": 2.0}
    md = report["_md"]
    assert "clock_offset_applied_ms 0.0 (printed, not applied)" in md
    assert (
        "End-to-end latency: not measured" in md and "Pending time: not measured" in md
    )
    assert (
        "| L1 | 1 | 1 | 1 | 1/1 (100.0%) | 1/1 (100.0%) | 0 | 0 | 0 | 0 | 0/1 (0.0%) |"
        in md
    )


def test_clock_offset_is_absent_when_the_view_has_none(tmp_path):
    view = l1_view()
    del view["server"]["clock_offset_applied_ms"]
    report = corr(tmp_path, [view], l1_manifest())
    assert "clock_offset_applied_ms" not in report["runs"][0]["incidents"][0]
    assert "(printed, not applied)" not in report["_md"]


def test_clock_offset_is_printed_but_never_applied(tmp_path):
    view = l1_view()
    view["server"]["clock_offset_applied_ms"] = 900000.0
    report = corr(tmp_path, [view], l1_manifest())
    run = report["runs"][0]
    assert run["incidents"][0]["clock_offset_applied_ms"] == 900000.0
    assert run["expected"][0]["precision"]["verdict"] == "AGREES"


def test_gateway_tuple_disagreement_is_not_precise(tmp_path):
    view = l1_view()
    view["server"]["network_evidence"][0]["gateway_connection"]["orig_src_port"] = 40000
    run = corr(tmp_path, [view], l1_manifest())["runs"][0]
    assert ratio(run["figures"]["coverage"]) == (1, 1, 1.0)
    assert ratio(run["figures"]["precision"]) == (0, 1, 0.0)
    assert run["expected"][0]["precision"]["verdict"] == "TUPLE_DISAGREES"
    assert run["expected"][0]["precision"]["differing_fields"] == ["src_port"]


@pytest.mark.parametrize(
    "first_seen,verdict",
    [
        ("2026-11-15T10:30:03.890Z", "AGREES"),  # start 05.890 - 2 s, inclusive
        ("2026-11-15T10:30:03.889Z", "TIME_OUTSIDE_TOLERANCE"),
        ("2026-11-15T10:30:09.100Z", "AGREES"),  # end 07.100 + 2 s, inclusive
        ("2026-11-15T10:30:09.101Z", "TIME_OUTSIDE_TOLERANCE"),
    ],
)
def test_gateway_time_tolerance_is_inclusive(tmp_path, first_seen, verdict):
    view = l1_view()
    view["server"]["network_evidence"][0]["gateway_connection"][
        "first_seen_utc"
    ] = first_seen
    run = corr(tmp_path, [view], l1_manifest())["runs"][0]
    assert run["expected"][0]["precision"]["verdict"] == verdict
    if verdict != "AGREES":
        assert (
            abs(run["expected"][0]["precision"]["delta_ms"]) == 2001
        )  # to the window bound


@pytest.mark.parametrize(
    "state,outcome",
    [("pending", "PENDING"), ("unmatched", "UNMATCHED"), ("ambiguous", "AMBIGUOUS")],
)
def test_each_state_has_its_own_count_and_stays_in_the_denominator(
    tmp_path, state, outcome
):
    view = l1_view()
    view["server"]["correlations"][0] |= {"state": state, "gateway_connection_id": None}
    if state == "ambiguous":
        view["server"]["correlations"][0]["candidates"] = [
            {"gateway_connection_id": "gw:a", "score": 2.0},
            {"gateway_connection_id": "gw:b", "score": 2.0},
        ]
    view["server"]["network_evidence"] = []
    report = corr(tmp_path, [view], l1_manifest())
    run = report["runs"][0]
    assert outcomes(report) == {outcome: 1}
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)
    assert ratio(run["figures"]["precision"]) == (0, 0, None)
    assert ratio(run["figures"]["ambiguity_rate"]) == (
        (1, 1, 1.0) if state == "ambiguous" else (0, 1, 0.0)
    )
    assert "N/A (0/0)" in report["_md"]
    if state == "ambiguous":
        assert run["expected"][0]["correlation"]["candidates"] == ["gw:a", "gw:b"]


def test_connection_without_correlation_row(tmp_path):
    view = l1_view()
    view["server"]["correlations"] = []
    view["server"]["network_evidence"] = []
    report = corr(tmp_path, [view], l1_manifest())
    assert outcomes(report) == {"NO_CORRELATION_ROW": 1}
    assert ratio(report["runs"][0]["figures"]["coverage"]) == (0, 1, 0.0)


def test_matched_gateway_record_missing_from_view(tmp_path):
    view = l1_view()
    view["server"]["network_evidence"] = []
    run = corr(tmp_path, [view], l1_manifest())["runs"][0]
    assert (
        run["expected"][0]["precision"]["verdict"] == "GATEWAY_RECORD_MISSING_FROM_VIEW"
    )
    assert ratio(run["figures"]["precision"]) == (0, 1, 0.0)


def test_missing_view_counts_in_the_denominator(tmp_path):
    report = corr(tmp_path, [], l1_manifest())
    run = report["runs"][0]
    assert report["status"] == "COMPLETED_WITH_UNRESOLVED_RUNS"
    assert run["status"] == "VIEW_MISSING"
    assert outcomes(report) == {"VIEW_MISSING": 1}
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)
    assert ratio(run["figures"]["precision"]) == (0, 0, None)


def test_expected_tuple_comes_from_the_manifest_not_the_incident(tmp_path):
    view = l1_view()
    view["incident"]["connections"][0]["src_port"] = 40000
    view["server"]["network_evidence"][0]["gateway_connection"]["orig_src_port"] = 40000
    report = corr(tmp_path, [view], l1_manifest())
    run = report["runs"][0]
    assert outcomes(report) == {"CONNECTION_NOT_IN_INCIDENT": 1}
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)
    # The incident's own match has neither a credited gateway id nor the manifest
    # tuple, so it is not judged; the manifest connection still gets no credit.
    assert verdicts(report) == {}
    assert run["figures"]["matched_not_judged"] == 1
    assert ratio(run["figures"]["precision"]) == (0, 0, None)


def with_extra(view, conn_fields, correlation, gateway=None):
    """SYNTHETIC: one more incident connection with its correlation and gateway record."""
    base = deepcopy(view["incident"]["connections"][0])
    extra = base | {"connection_id": "conn-extra"} | conn_fields
    view["incident"]["connections"].append(extra)
    view["server"]["correlations"].append(
        {"connection_id": "conn-extra", "candidates": [], "basis": "observed"}
        | correlation
    )
    if gateway is not None:
        view["server"]["network_evidence"].append(
            {
                "gateway_connection": gateway_for(extra, "gw:conn-extra") | gateway,
                "flows": [],
            }
        )
    return view


MATCH = {"state": "matched", "gateway_connection_id": "gw:conn-extra", "score": 2.5}
UNTIED_NOT_JUDGED = (
    "its gateway record has the tuple of steps/5 within the tolerance, but no "
    "incident connection is tied to steps/5: probably that connection itself, "
    "which the evaluator could not tie"
)


def test_unrelated_match_is_not_judged(tmp_path):
    view = with_extra(l1_view(), {"src_port": 51600}, MATCH, {})
    report = corr(tmp_path, [view], l1_manifest())
    run = report["runs"][0]
    assert ratio(run["figures"]["coverage"]) == (1, 1, 1.0)
    assert ratio(run["figures"]["precision"]) == (1, 1, 1.0)
    assert run["figures"]["matched_not_judged"] == 1
    assert run["matched_not_in_manifest"] == []
    (entry,) = run["matched_not_judged"]
    assert entry["connection_id"] == "conn-extra"
    assert entry["gateway_tuple"]["src_port"] == 51600
    assert (
        entry["reason"]
        == "its gateway record belongs to no manifest connection of this run"
    )
    assert run["outside_metrics"]["counts"]["MATCHED_NOT_JUDGED"] == {"matched": 1}
    assert report["total"]["matched_not_judged"] == 1
    assert "Automatic matches not judged" in report["_md"]


def test_unrelated_dns_match_leaves_precision_unchanged(tmp_path):
    baseline = corr(tmp_path, [l1_view()], l1_manifest(), name="base")["runs"][0]
    dns = {
        "protocol": "UDP",
        "src_port": 41000,
        "dst_ip": "192.168.30.1",
        "dst_port": 53,
    }
    report = corr(tmp_path, [with_extra(l1_view(), dns, MATCH, {})], l1_manifest())
    run = report["runs"][0]
    assert run["figures"]["precision"] == baseline["figures"]["precision"]
    assert run["figures"]["coverage"] == baseline["figures"]["coverage"]
    (entry,) = run["matched_not_judged"]
    assert entry["gateway_tuple"] == {
        "protocol": "UDP",
        "direction": "outbound",
        "src_ip": "192.168.10.10",
        "src_port": 41000,
        "dst_ip": "192.168.30.1",
        "dst_port": 53,
    }
    assert "UDP 192.168.10.10:41000 -&gt; 192.168.30.1:53" in report["_md"]


def test_match_sharing_a_credited_gateway_record_counts_against_precision(tmp_path):
    view = with_extra(
        l1_view(),
        {"src_port": 51600},
        MATCH | {"gateway_connection_id": "gw:conn-00500"},
    )
    run = corr(tmp_path, [view], l1_manifest())["runs"][0]
    assert ratio(run["figures"]["precision"]) == (1, 2, 0.5)
    (entry,) = run["matched_not_in_manifest"]
    assert (
        entry["reason"]
        == "its gateway record gw:conn-00500 is the one credited to steps/5"
    )
    assert run["figures"]["matched_not_judged"] == 0


@pytest.mark.parametrize(
    "first_seen,judged",
    [("2026-11-15T10:30:09.100Z", True), ("2026-11-15T10:30:09.101Z", False)],
)
def test_match_whose_gateway_record_has_an_expected_tuple(tmp_path, first_seen, judged):
    # The incident reports another source port; the gateway record is the manifest's.
    gateway = {"orig_src_port": 51542, "first_seen_utc": first_seen}
    view = with_extra(l1_view(), {"src_port": 51600}, MATCH, gateway)
    run = corr(tmp_path, [view], l1_manifest())["runs"][0]
    if judged:
        assert ratio(run["figures"]["precision"]) == (1, 2, 0.5)
        assert run["matched_not_in_manifest"][0]["reason"] == (
            "its gateway record has the tuple of steps/5 within the tolerance"
        )
    else:
        assert ratio(run["figures"]["precision"]) == (1, 1, 1.0)
        assert run["figures"]["matched_not_judged"] == 1


def test_every_connection_left_out_of_the_metrics_is_counted_with_its_state(tmp_path):
    view = with_extra(l1_view(), {"src_port": 51600}, {"state": "pending"})
    pin = deepcopy(view["incident"]["connections"][0]) | {
        "connection_id": "conn-pin",
        "src_port": 51601,
    }
    view["incident"]["connections"].append(pin)
    view["server"]["correlations"].append(
        {
            "connection_id": "conn-pin",
            "state": "matched",
            "gateway_connection_id": "gw:conn-pin",
            "score": 2.0,
            "candidates": [],
            "basis": "inferred",
            "note": "analyst pinned by a: b",
        }
    )
    lonely = deepcopy(view["incident"]["connections"][0]) | {
        "connection_id": "conn-norow",
        "src_port": 51602,
    }
    view["incident"]["connections"].append(lonely)
    report = corr(tmp_path, [view], l1_manifest())
    counts = report["runs"][0]["outside_metrics"]["counts"]
    assert counts == {
        "MATCHED_NOT_JUDGED": {},
        "MATCHED_JOIN_UNRESOLVED": {},
        "MATCHED_UNSUCCESSFUL_ATTEMPT": {},
        "ANALYST_PIN_NOT_IN_MANIFEST": {"matched": 1},
        "NOT_MATCHED_NOT_IN_MANIFEST": {"no correlation row": 1, "pending": 1},
        "NOT_ESTABLISHED_ATTEMPT": {},
    }
    assert report["total"]["outside_metrics"] == counts
    md = report["_md"]
    assert "| NOT_MATCHED_NOT_IN_MANIFEST | pending | 1 |" in md
    assert "| ANALYST_PIN_NOT_IN_MANIFEST | matched | 1 |" in md
    assert "conn-norow" in md


def test_analyst_pin_is_listed_and_treated_as_ambiguous(tmp_path):
    view = l1_view()
    view["server"]["correlations"][0] |= {
        "basis": "inferred",
        "note": "analyst pinned by analyst-1: chosen by hand",
        "candidates": [{"gateway_connection_id": "gw:conn-00500", "score": 2.5}],
    }
    report = corr(tmp_path, [view], l1_manifest())
    run = report["runs"][0]
    assert outcomes(report) == {"ANALYST_PINNED": 1}
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)
    assert ratio(run["figures"]["ambiguity_rate"]) == (1, 1, 1.0)
    assert ratio(run["figures"]["precision"]) == (0, 0, None)
    assert run["matched_not_in_manifest"] == []
    (pin,) = run["analyst_pins"]
    assert pin["connection_id"] == "conn-000123" and pin["tied_to"] == ["steps/5"]
    assert "Analyst pins" in report["_md"]


def test_pin_not_in_manifest_stays_out_of_precision(tmp_path):
    view = l1_view()
    extra = deepcopy(view["incident"]["connections"][0]) | {
        "connection_id": "conn-extra",
        "src_port": 51600,
    }
    view["incident"]["connections"].append(extra)
    view["server"]["correlations"].append(
        {
            "connection_id": "conn-extra",
            "state": "matched",
            "gateway_connection_id": "gw:conn-extra",
            "score": 2.0,
            "candidates": [],
            "basis": "inferred",
            "note": "analyst pinned by a: b",
        }
    )
    run = corr(tmp_path, [view], l1_manifest())["runs"][0]
    assert ratio(run["figures"]["precision"]) == (1, 1, 1.0)
    assert [p["connection_id"] for p in run["analyst_pins"]] == ["conn-extra"]
    assert run["analyst_pins"][0]["tied_to"] == []


def test_l1_without_http_200_is_incomplete_ground_truth(tmp_path):
    manifest = l1_manifest()
    del manifest["steps"][5]["http_status"]
    report = corr(tmp_path, [l1_view()], manifest)
    run = report["runs"][0]
    assert outcomes(report) == {"GROUND_TRUTH_INCOMPLETE": 1}
    assert run["expected"][0]["ground_truth_gap"].startswith(
        "ESTABLISHMENT_NOT_CONFIRMED"
    )
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)
    # The incident's match has the step's tuple, but the step (incomplete ground
    # truth) has no tied incident connection: probably that connection, not judged.
    assert verdicts(report) == {}
    (entry,) = run["matched_not_judged"]
    assert entry["fits_expected"] == ["steps/5"]
    assert "incomplete ground truth" in entry["reason"]


def test_missing_socket_field_is_incomplete_ground_truth(tmp_path):
    manifest = l1_manifest()
    del manifest["steps"][5]["src_port"]
    run = corr(tmp_path, [l1_view()], manifest)["runs"][0]
    assert run["expected"][0]["outcome"] == "GROUND_TRUTH_INCOMPLETE"
    assert run["expected"][0]["ground_truth_gap"] == "missing src_port"
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)


def test_inbound_gateway_record_is_compared_reversed():
    record = GatewayConnection.model_validate(
        gateway_for(
            {
                "protocol": "TCP",
                "src_ip": "192.168.20.10",
                "src_port": 51000,
                "dst_ip": "192.168.10.10",
                "dst_port": 22,
                "first_seen_utc": stamp(1),
            },
            "gw:in",
        )
    )
    assert gateway_tuple(record, "inbound") == {
        "protocol": "TCP",
        "direction": "inbound",
        "dst_ip": "192.168.20.10",
        "dst_port": 51000,
        "src_ip": "192.168.10.10",
        "src_port": 22,
    }


# ------------------------------------------------------------ L3 and attempts


def test_l3_versions_grow_and_only_the_final_view_covers_all_30(tmp_path):
    versions = core_versions(
        "/usr/bin/python3.11", L3_CONNECTS, {15, 20, 25, 30}, f"{ENDPOINT}:INC-l3v"
    )
    assert [v["incident_version"] for v in versions] == [1, 2, 3, 4]
    assert [len(v["connections"]) for v in versions] == [15, 20, 25, 30]
    manifest = fixture("L3")[1]
    expected = {1: (15, 30), 2: (20, 30), 3: (25, 30), 4: (30, 30)}
    for version in versions:
        number = version["incident_version"]
        report = corr(tmp_path, [matched_view(version)], manifest, name=f"v{number}")
        run = report["runs"][0]
        assert run["status"] == "EVALUATED"
        assert run["incidents"][0]["version"] == number
        matched, total = expected[number]
        assert ratio(run["figures"]["coverage"])[:2] == (matched, total)
        assert ratio(run["figures"]["precision"]) == (matched, matched, 1.0)
        missing = total - matched
        assert outcomes(report) == {
            "MATCHED": matched,
            **({"CONNECTION_NOT_IN_INCIDENT": missing} if missing else {}),
        }


def test_l3_pending_correlations_of_a_new_version(tmp_path):
    (version,) = core_versions(
        "/usr/bin/python3.11", L3_CONNECTS, {30}, f"{ENDPOINT}:INC-l3p"
    )
    late = {c["connection_id"] for c in version["connections"][25:]}
    report = corr(
        tmp_path,
        [matched_view(version, states=dict.fromkeys(late, "pending"))],
        fixture("L3")[1],
    )
    assert outcomes(report) == {"MATCHED": 25, "PENDING": 5}
    assert ratio(report["runs"][0]["figures"]["coverage"]) == (25, 30, 25 / 30)


def l3_manifest_with_attempts():
    manifest = fixture("L3")[1]
    attempts = []
    for index, step in enumerate(manifest["steps"]):
        if step["kind"] == "connection":
            attempts.append(
                {
                    "pid": 900,
                    "start_utc": step["start_utc"],
                    "end_utc": step["end_utc"],
                    "target": {"dst_ip": step["dst_ip"], "dst_port": step["dst_port"]},
                    "outcome": "established",
                    "connection_step": index,
                }
            )
    attempts += [
        {
            "pid": 900,
            "start_utc": stamp(6.5),
            "end_utc": stamp(6.51),
            "target": {"dst_ip": "192.168.20.10", "dst_port": 9200},
            "outcome": "refused",
        },
        {
            "pid": 900,
            "start_utc": stamp(6.6),
            "end_utc": stamp(6.9),
            "target": {"dst_ip": "192.168.20.10", "dst_port": 9201},
            "outcome": "timeout",
        },
        {
            "pid": 900,
            "start_utc": stamp(6.95),
            "end_utc": stamp(6.96),
            "target": {"dst_ip": "192.168.20.10", "dst_port": 9202},
            "outcome": "established",
        },
    ]
    manifest["attempts"] = attempts
    return manifest


def test_l3_counts_only_established_and_lists_refused_and_timeouts(tmp_path):
    (version,) = core_versions(
        "/usr/bin/python3.11", L3_CONNECTS, {30}, f"{ENDPOINT}:INC-l3a"
    )
    report = corr(tmp_path, [matched_view(version)], l3_manifest_with_attempts())
    run = report["runs"][0]
    # 30 socket observations plus one established attempt with no socket observation.
    assert run["figures"]["expected"] == 31
    assert outcomes(report) == {"MATCHED": 30, "GROUND_TRUTH_INCOMPLETE": 1}
    assert run["not_established_attempts"]["counts"] == {"refused": 1, "timeout": 1}
    assert [a["outcome"] for a in run["not_established_attempts"]["attempts"]] == [
        "refused",
        "timeout",
    ]
    assert report["total"]["not_established_attempts"] == {"refused": 1, "timeout": 1}
    assert (
        "Not-established attempts (not counted): refused 1, timeout 1." in report["_md"]
    )


def test_all_attempts_refused_gives_not_available_ratios(tmp_path):
    manifest = fixture("L3")[1]
    manifest["steps"] = manifest["steps"][:1]
    manifest["attempts"] = [
        {
            "pid": 900,
            "start_utc": stamp(1),
            "end_utc": stamp(1.01),
            "target": {"dst_ip": "192.168.20.10", "dst_port": 9100},
            "outcome": "refused",
        }
    ]
    report = corr(tmp_path, [], manifest)
    figures = report["runs"][0]["figures"]
    assert figures["expected"] == 0
    for name in ("coverage", "precision", "ambiguity_rate"):
        assert ratio(figures[name]) == (0, 0, None)
    assert report["runs"][0]["not_established_attempts"]["counts"] == {"refused": 1}
    assert report["scenarios"]["L3"]["per_run"]["coverage"] == {
        "runs_with_value": 0,
        "runs_without_value": 1,
    }
    assert "N/A (0/0)" in report["_md"]


# ------------------------------------------------------------ port reuse (synthetic only)


def port_reuse(tolerance):
    """L2: the same full tuple twice, 1 s apart, with disjoint manifest windows."""
    connects = [(1.0, 50001, 9000), (2.0, 50001, 9000)]
    (version,) = core_versions(
        "/lab/bin/beacon-sim", connects, {2}, f"{ENDPOINT}:INC-reuse"
    )
    assert len(version["connections"]) == 2
    manifest = fixture("L2")[1]
    step = manifest["steps"][1]
    manifest["steps"] = [manifest["steps"][0]] + [
        step
        | {
            "src_port": 50001,
            "start_utc": stamp(t - 0.001),
            "end_utc": stamp(t + 0.001),
        }
        for t in (1.0, 2.0)
    ]
    return version, manifest, tolerance


def test_port_reuse_reported_ambiguous_by_the_server(tmp_path):
    version, manifest, tolerance = port_reuse("0.5")
    ids = [c["connection_id"] for c in version["connections"]]
    report = corr(
        tmp_path,
        [matched_view(version, states=dict.fromkeys(ids, "ambiguous"))],
        manifest,
        tolerance,
    )
    run = report["runs"][0]
    assert outcomes(report) == {"AMBIGUOUS": 2}
    assert ratio(run["figures"]["ambiguity_rate"]) == (2, 2, 1.0)
    assert ratio(run["figures"]["coverage"]) == (0, 2, 0.0)


def test_port_reuse_time_that_fits_both_windows_is_not_precise(tmp_path):
    version, manifest, _ = port_reuse(None)
    report = corr(tmp_path, [matched_view(version)], manifest, "1.5", name="wide")
    assert verdicts(report) == {"TIME_DOES_NOT_IDENTIFY_OCCURRENCE": 2}
    narrow = corr(tmp_path, [matched_view(version)], manifest, "0.5", name="narrow")
    assert verdicts(narrow) == {"AGREES": 2}


# ------------------------------------------------------------ several incidents


def test_two_unlinked_incidents_for_one_run_are_not_associated(tmp_path):
    first = l1_view()
    second = deepcopy(first)
    second["incident"]["incident_id"] = "linux-vm-01:INC-20261115T103007-0002"
    report = corr(tmp_path, [first, second], l1_manifest())
    run = report["runs"][0]
    assert run["status"] == "RUN_NOT_ASSOCIATED"
    assert run["association"]["compare_status"] == "AMBIGUOUS_INCIDENT"
    assert outcomes(report) == {"RUN_NOT_ASSOCIATED": 1}
    assert len(run["association"]["incident_candidates"]) == 2
    assert len(report["unassigned_views"]) == 2


def test_linked_members_are_scored_together(tmp_path):
    first, second, manifest = l3_chain()
    report = corr(tmp_path, [matched_view(first), matched_view(second)], manifest)
    run = report["runs"][0]
    assert [i["incident_id"] for i in run["incidents"]] == [I1, I2]
    assert ratio(run["figures"]["coverage"]) == (30, 30, 1.0)
    assert ratio(run["figures"]["precision"]) == (30, 30, 1.0)


def test_linked_members_that_disagree_get_no_credit(tmp_path):
    first = l3_incident(range(1, 17), I1)
    second = l3_incident(range(16, 31), I2, related=[I1])
    shared = [
        c["connection_id"] for c in second["connections"] if c["dst_port"] == 9115
    ]
    report = corr(
        tmp_path,
        [
            matched_view(first),
            matched_view(second, states=dict.fromkeys(shared, "pending")),
        ],
        fixture("L3")[1],
    )
    run = report["runs"][0]
    assert run["status"] == "EVALUATED"
    assert outcomes(report) == {"MATCHED": 29, "MEMBER_VIEWS_DISAGREE": 1}
    # The member's automatic match of the disputed connection is tied but not
    # credited: outside precision as MATCHED_JOIN_UNRESOLVED.
    assert ratio(run["figures"]["precision"]) == (29, 29, 1.0)
    assert run["matched_not_in_manifest"] == []
    (entry,) = run["matched_join_unresolved"]
    assert entry["incident_id"] == I1
    assert entry["join_outcomes"] == ["MEMBER_VIEWS_DISAGREE"]
    assert run["figures"]["matched_join_unresolved"] == 1


def test_linked_members_that_agree_count_once(tmp_path):
    first = l3_incident(range(1, 17), I1)
    second = l3_incident(range(16, 31), I2, related=[I1])
    # Same gateway id for the shared connection in both members.
    view_a, view_b = matched_view(first), matched_view(second)
    shared_a, shared_b = (
        next(x["connection_id"] for x in inc["connections"] if x["dst_port"] == 9115)
        for inc in (first, second)
    )
    for row in view_b["server"]["correlations"]:
        if row["connection_id"] == shared_b:
            row["gateway_connection_id"] = f"gw:{shared_a}"
    for item in view_b["server"]["network_evidence"]:
        if item["gateway_connection"]["gateway_connection_id"] == f"gw:{shared_b}":
            item["gateway_connection"]["gateway_connection_id"] = f"gw:{shared_a}"
    report = corr(tmp_path, [view_a, view_b], fixture("L3")[1])
    run = report["runs"][0]
    assert outcomes(report) == {"MATCHED": 30}
    assert ratio(run["figures"]["precision"]) == (30, 30, 1.0)
    assert run["matched_not_in_manifest"] == []


# ------------------------------------------------------------ inputs and errors


def test_views_directory_and_unassigned_view(tmp_path):
    other = l1_view()
    other["incident"] = deepcopy(other["incident"]) | {
        "incident_id": "linux-vm-01:INC-other",
        "endpoint_id": "linux-vm-02",
    }
    report = corr(tmp_path, {"a.json": l1_view(), "b.json": [other]}, l1_manifest())
    assert [s["name"] for s in report["inputs"]["views"]] == ["a.json", "b.json"]
    assert [s["views"] for s in report["inputs"]["views"]] == [1, 1]
    assert report["runs"][0]["status"] == "EVALUATED"
    assert [v["incident_id"] for v in report["unassigned_views"]] == [
        "linux-vm-01:INC-other"
    ]


@pytest.mark.parametrize("same_version", [True, False])
def test_one_view_per_incident(tmp_path, capsys, same_version):
    first = l1_view()
    second = deepcopy(first)
    if not same_version:
        second["incident"]["incident_version"] = 2
    corr(tmp_path, [first, second], l1_manifest(), expected_exit=2)
    message = json.loads(capsys.readouterr().err)["message"]
    assert message.startswith(
        "DUPLICATE_INCIDENT_VIEW: views.json index 0 and views.json index 1"
    )


@pytest.mark.parametrize(
    "mutate,code",
    [
        (
            lambda v: v.pop("server"),
            "INVALID_VIEW: views.json index 0, view schema check failed at <root>",
        ),
        (
            lambda v: v["incident"].pop("incident_id"),
            "INVALID_VIEW: views.json index 0, incident, canonical schema check failed",
        ),
        (
            lambda v: v["server"].update(received_at_utc="yesterday"),
            "INVALID_VIEW: views.json index 0, ",
        ),
        (
            lambda v: v["server"]["correlations"].append(
                deepcopy(v["server"]["correlations"][0])
            ),
            "INVALID_VIEW: views.json index 0, two correlations for one connection_id",
        ),
    ],
)
def test_invalid_views_exit_2(tmp_path, capsys, mutate, code):
    view = l1_view()
    mutate(view)
    corr(tmp_path, [view], l1_manifest(), expected_exit=2)
    assert json.loads(capsys.readouterr().err)["message"].startswith(code)


def test_bad_json_and_bad_tolerance(tmp_path, capsys):
    corr(tmp_path, "[{", l1_manifest(), expected_exit=2, name="json")
    assert json.loads(capsys.readouterr().err)["message"].startswith(
        "INVALID_JSON: views.json"
    )
    for value in ("0", "-1", "nan", "inf", "soon"):
        with pytest.raises(SystemExit) as exc:
            corr(
                tmp_path, [l1_view()], l1_manifest(), tolerance=value, name=f"t{value}"
            )
        assert exc.value.code == 2


def test_tolerance_is_required(tmp_path):
    with pytest.raises(SystemExit) as exc:
        main(
            [
                "correlation",
                "--views",
                "v.json",
                "--manifests",
                "m",
                "--out",
                "a",
                "--json-out",
                "b",
            ]
        )
    assert exc.value.code == 2


def test_output_collision_unreadable_input_and_untouched_reports(tmp_path, capsys):
    views = tmp_path / "views.json"
    views.write_text(json.dumps([l1_view()]))
    manifest = tmp_path / "m.json"
    manifest.write_text(json.dumps(l1_manifest()))
    out, data = tmp_path / "c.md", tmp_path / "c.json"
    out.write_text("old md")
    data.write_text("old json")
    base = [
        "correlation",
        "--views",
        str(views),
        "--manifests",
        str(manifest),
        "--time-tolerance-seconds",
        "2",
        "--out",
        str(out),
        "--json-out",
        str(data),
    ]
    collide = base[:-1] + [str(views)]
    assert main(collide) == 2
    assert "OUTPUT_COLLISION" in capsys.readouterr().err
    views.write_text("[")
    assert main(base) == 2
    views.chmod(0)
    try:
        assert main(base) == 3
        assert "INPUT_IO" in capsys.readouterr().err
    finally:
        views.chmod(0o600)
    assert out.read_text() == "old md" and data.read_text() == "old json"
    empty = tmp_path / "empty"
    empty.mkdir()
    base[2] = str(empty)
    assert main(base) == 2
    assert "INVALID_VIEW: directory contains no JSON files" in capsys.readouterr().err


def test_reports_are_deterministic(tmp_path):
    first = corr(tmp_path, [l1_view()], l1_manifest(), name="a")
    second = corr(tmp_path, [l1_view()], l1_manifest(), name="b")
    assert (tmp_path / "a/c.json").read_bytes() == (tmp_path / "b/c.json").read_bytes()
    assert (tmp_path / "a/c.md").read_bytes() == (tmp_path / "b/c.md").read_bytes()
    assert first["_md"] == second["_md"]


def test_untrusted_note_is_escaped(tmp_path):
    view = l1_view()
    view["server"]["correlations"][0] |= {
        "state": "unmatched",
        "gateway_connection_id": None,
        "note": "a\nb|`x`\x1b[31m",
    }
    view["server"]["network_evidence"] = []
    report = corr(tmp_path, [view], l1_manifest())
    assert "\x1b" not in report["_md"]
    assert (
        report["runs"][0]["expected"][0]["correlation"]["note"] == "a\\nb|`x`\\x1b[31m"
    )


# ------------------------------------------------------------ unsuccessful attempts


def l3_with_extra_connects(extra):
    (version,) = core_versions(
        "/usr/bin/python3.11",
        L3_CONNECTS + extra,
        {30 + len(extra)},
        f"{ENDPOINT}:INC-l3u",
    )
    return version


def test_match_of_a_refused_attempt_is_outside_precision(tmp_path):
    # The refused attempt to port 9200 runs 6.500-6.510 s; the connect is at 6.505 s.
    version = l3_with_extra_connects([(6.505, 50031, 9200)])
    report = corr(tmp_path, [matched_view(version)], l3_manifest_with_attempts())
    run = report["runs"][0]
    assert ratio(run["figures"]["precision"]) == (30, 30, 1.0)
    assert run["figures"]["matched_unsuccessful_attempts"] == 1
    assert run["matched_not_in_manifest"] == []
    (entry,) = run["matched_unsuccessful_attempts"]
    assert (entry["manifest_attempt"], entry["attempt_outcome"]) == (30, "refused")
    assert entry["incident_tuple"]["dst_port"] == 9200
    assert report["total"]["matched_unsuccessful_attempts"] == 1
    assert ratio(report["total"]["precision"]) == (30, 30, 1.0)
    assert "Automatic matches of unsuccessful manifest attempts" in report["_md"]


def test_match_of_a_timed_out_attempt_is_outside_precision(tmp_path):
    version = l3_with_extra_connects([(6.7, 50031, 9201)])
    run = corr(tmp_path, [matched_view(version)], l3_manifest_with_attempts())["runs"][
        0
    ]
    assert run["figures"]["matched_unsuccessful_attempts"] == 1
    assert run["matched_unsuccessful_attempts"][0]["attempt_outcome"] == "timeout"
    assert ratio(run["figures"]["precision"]) == (30, 30, 1.0)


def test_match_fitting_two_unsuccessful_attempts_is_not_judged(tmp_path):
    version = l3_with_extra_connects([(6.505, 50031, 9200)])
    manifest = l3_manifest_with_attempts()
    manifest["attempts"].append(
        {
            "pid": 900,
            "start_utc": stamp(6.49),
            "end_utc": stamp(6.52),
            "target": {"dst_ip": "192.168.20.10", "dst_port": 9200},
            "outcome": "refused",
        }
    )
    run = corr(tmp_path, [matched_view(version)], manifest)["runs"][0]
    assert run["figures"]["matched_unsuccessful_attempts"] == 0
    (entry,) = run["matched_not_judged"]
    assert (
        entry["attempt_note"]
        == "fits several unsuccessful manifest attempts: attempts/30, attempts/33"
    )
    assert ratio(run["figures"]["precision"]) == (30, 30, 1.0)


def test_attempt_fitting_two_matches_is_not_judged(tmp_path):
    version = l3_with_extra_connects([(6.503, 50031, 9200), (6.507, 50032, 9200)])
    run = corr(tmp_path, [matched_view(version)], l3_manifest_with_attempts())["runs"][
        0
    ]
    assert run["figures"]["matched_unsuccessful_attempts"] == 0
    assert [e["attempt_note"] for e in run["matched_not_judged"]] == [
        "attempts/30 (unsuccessful) fits several incident connections"
    ] * 2
    assert ratio(run["figures"]["precision"]) == (30, 30, 1.0)


def test_match_outside_the_attempt_window_is_not_judged(tmp_path):
    version = l3_with_extra_connects([(6.52, 50031, 9200)])
    run = corr(tmp_path, [matched_view(version)], l3_manifest_with_attempts())["runs"][
        0
    ]
    assert run["figures"]["matched_unsuccessful_attempts"] == 0
    assert run["matched_not_judged"][0]["reason"] == (
        "its gateway record belongs to no manifest connection of this run"
    )
    assert "attempt_note" not in run["matched_not_judged"][0]


# ------------------------------------------------------------ remaining outcomes


def test_connection_unverified_in_incident(tmp_path):
    manifest = l1_manifest()
    # Same tuple, but the incident's connect (06.000) is outside this window.
    manifest["steps"][5] |= {"start_utc": "2026-11-15T10:30:07.000Z"}
    report = corr(tmp_path, [l1_view()], manifest)
    run = report["runs"][0]
    assert outcomes(report) == {"CONNECTION_UNVERIFIED_IN_INCIDENT": 1}
    assert run["expected"][0]["reason"].startswith(
        "a connection with this tuple is in the incident"
    )
    # The server's match has the step's tuple and time, and the step has no tied
    # incident connection: probably that very connection, so it is not judged.
    assert verdicts(report) == {}
    assert ratio(run["figures"]["precision"]) == (0, 0, None)
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)
    assert run["matched_not_in_manifest"] == []
    (entry,) = run["matched_not_judged"]
    assert entry["connection_id"] == "conn-000123"
    assert entry["fits_expected"] == ["steps/5"]
    assert entry["reason"] == UNTIED_NOT_JUDGED
    assert run["outside_metrics"]["counts"]["MATCHED_NOT_JUDGED"] == {"matched": 1}


def test_two_incident_connections_for_one_step_are_join_ambiguous(tmp_path):
    view = l1_view()
    twin = deepcopy(view["incident"]["connections"][0]) | {"connection_id": "conn-twin"}
    view["incident"]["connections"].append(twin)
    report = corr(tmp_path, [view], l1_manifest())
    run = report["runs"][0]
    assert outcomes(report) == {"CONNECTION_JOIN_AMBIGUOUS": 1}
    assert (
        run["expected"][0]["reason"]
        == "several incident connections fit this manifest connection"
    )
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)


def test_one_incident_connection_for_two_steps_is_join_ambiguous(tmp_path):
    manifest = l1_manifest()
    manifest["steps"].append(
        manifest["steps"][5] | {"end_utc": "2026-11-15T10:30:07.000Z"}
    )
    report = corr(tmp_path, [l1_view()], manifest)
    run = report["runs"][0]
    assert outcomes(report) == {"CONNECTION_JOIN_AMBIGUOUS": 2}
    assert run["expected"][0]["also_fits"] == ["steps/6"]
    assert verdicts(report) == {}
    assert ratio(run["figures"]["precision"]) == (0, 0, None)
    assert ratio(run["figures"]["coverage"]) == (0, 2, 0.0)
    (entry,) = run["matched_join_unresolved"]
    assert entry["connection_id"] == "conn-000123"
    assert entry["join_outcomes"] == ["CONNECTION_JOIN_AMBIGUOUS"]
    assert entry["tied_to"] == ["0.json steps/5", "0.json steps/6"]
    assert "gateway_note" not in entry
    assert run["figures"]["matched_join_unresolved"] == 1
    assert run["outside_metrics"]["counts"]["MATCHED_JOIN_UNRESOLVED"] == {"matched": 1}


def test_duplicated_gateway_record_in_view(tmp_path):
    view = l1_view()
    view["server"]["network_evidence"].append(
        deepcopy(view["server"]["network_evidence"][0])
    )
    run = corr(tmp_path, [view], l1_manifest())["runs"][0]
    assert (
        run["expected"][0]["precision"]["verdict"]
        == "GATEWAY_RECORD_DUPLICATED_IN_VIEW"
    )
    assert ratio(run["figures"]["precision"]) == (0, 1, 0.0)


def test_matched_without_gateway_id(tmp_path):
    view = l1_view()
    view["server"]["correlations"][0]["gateway_connection_id"] = None
    run = corr(tmp_path, [view], l1_manifest())["runs"][0]
    assert run["expected"][0]["outcome"] == "MATCHED"
    assert run["expected"][0]["precision"]["verdict"] == "MATCHED_WITHOUT_GATEWAY_ID"
    assert ratio(run["figures"]["precision"]) == (0, 1, 0.0)


def shifted(document, seconds):
    """SYNTHETIC: the L1 fixture's text with times moved, PIDs +100 and port 51642."""

    def bump(match):
        moment = utc(match.group(0)) + timedelta(seconds=seconds)
        return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")

    text = re.sub(r"2026-11-15T\d\d:\d\d:\d\d\.\d{3}Z", bump, json.dumps(document))
    for pid in ("4210", "4211", "4212", "4215"):
        text = re.sub(
            rf'("p?pid": ){pid}\b',
            lambda m, p=pid: m.group(1) + str(int(p) + 100),
            text,
        )
    return json.loads(text.replace("51542", "51642"))


def two_runs_one_incident():
    """SYNTHETIC: two L1 runs anchored by their own rule matches in one incident. Run
    B also observed A's curl and its socket, so A's connection ties to a step of each
    run."""
    incident = l1_view()["incident"]
    second = shifted(incident, 10)
    second = json.loads(
        json.dumps(second)
        .replace("exec-", "exec-b")
        .replace("evt-0", "evt-1")
        .replace("conn-000123", "conn-000223")
    )
    both = merged(incident, second)
    manifest_a = l1_manifest()
    manifest_b = shifted(manifest_a, 10)
    manifest_b["start_utc"] = manifest_a["steps"][4]["start_utc"]
    manifest_b["steps"] += [
        deepcopy(manifest_a["steps"][4]),
        deepcopy(manifest_a["steps"][5]),
    ]
    return both, manifest_a, manifest_b


def test_connection_claimed_by_several_runs(tmp_path):
    both, manifest_a, manifest_b = two_runs_one_incident()
    report = corr(tmp_path, [matched_view(both)], [manifest_a, manifest_b])
    run_a, run_b = report["runs"]
    assert run_a["status"] == run_b["status"] == "EVALUATED"
    assert "SHARED_INCIDENT" in run_a["association"]["diagnostics"]
    assert outcomes(report, 0) == {"CONNECTION_CLAIMED_BY_SEVERAL_RUNS": 1}
    assert outcomes(report, 1) == {
        "MATCHED": 1,
        "CONNECTION_CLAIMED_BY_SEVERAL_RUNS": 1,
    }
    assert run_a["expected"][0]["connection_id"] == "conn-000123"
    # A's automatic match earns no credit in either run; it is outside precision as
    # MATCHED_JOIN_UNRESOLVED in both runs and counts once in the total.
    assert verdicts(report, 0) == {}
    assert verdicts(report, 1) == {"AGREES": 1}
    assert ratio(report["total"]["precision"]) == (1, 1, 1.0)
    for run in (run_a, run_b):
        (entry,) = run["matched_join_unresolved"]
        assert entry["connection_id"] == "conn-000123"
        assert entry["join_outcomes"] == ["CONNECTION_CLAIMED_BY_SEVERAL_RUNS"]
    assert report["total"]["matched_join_unresolved"] == 1
    assert report["total"]["outside_metrics"]["MATCHED_JOIN_UNRESOLVED"] == {
        "matched": 1
    }


def test_limitations_say_port_reuse_is_synthetic_only(tmp_path):
    report = corr(tmp_path, [l1_view()], l1_manifest())
    text = "Port reuse was tested with synthetic data only, not in the lab."
    assert text in report["limitations"]
    assert f"- {text}" in report["_md"]


# ------------------------------------------------ evaluator join failures (PR #71)


def test_untied_match_of_a_step_not_in_the_incident_is_not_judged(tmp_path):
    # The incident reports another source port, so step 5 ties to nothing; the
    # server's gateway record has the manifest tuple and time.
    view = l1_view()
    view["incident"]["connections"][0]["src_port"] = 40000
    report = corr(tmp_path, [view], l1_manifest())
    run = report["runs"][0]
    assert outcomes(report) == {"CONNECTION_NOT_IN_INCIDENT": 1}
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)
    assert verdicts(report) == {}
    (entry,) = run["matched_not_judged"]
    assert entry["fits_expected"] == ["steps/5"]
    assert entry["reason"] == UNTIED_NOT_JUDGED
    assert report["total"]["matched_not_judged"] == 1


def twin_view():
    """SYNTHETIC: a second incident connection, without a correlation row, that ties
    to step 5 as well (CONNECTION_JOIN_AMBIGUOUS)."""
    view = l1_view()
    twin = deepcopy(view["incident"]["connections"][0]) | {"connection_id": "conn-twin"}
    view["incident"]["connections"].append(twin)
    return view


def test_join_ambiguous_step_match_is_join_unresolved(tmp_path):
    report = corr(tmp_path, [twin_view()], l1_manifest())
    run = report["runs"][0]
    assert outcomes(report) == {"CONNECTION_JOIN_AMBIGUOUS": 1}
    assert ratio(run["figures"]["coverage"]) == (0, 1, 0.0)
    assert ratio(run["figures"]["ambiguity_rate"]) == (0, 1, 0.0)
    assert verdicts(report) == {}
    assert ratio(run["figures"]["precision"]) == (0, 0, None)
    assert run["matched_not_in_manifest"] == run["matched_not_judged"] == []
    (entry,) = run["matched_join_unresolved"]
    assert entry["connection_id"] == "conn-000123"
    assert entry["join_outcomes"] == ["CONNECTION_JOIN_AMBIGUOUS"]
    assert entry["reason"] == (
        "tied to an expected connection whose join the evaluator could not "
        "resolve: 0.json steps/5 (CONNECTION_JOIN_AMBIGUOUS)"
    )
    figures = run["figures"]
    assert figures["matched_join_unresolved"] == 1
    assert figures["matched_join_unresolved_gateway_credited"] == 0
    counts = run["outside_metrics"]["counts"]
    assert counts["MATCHED_JOIN_UNRESOLVED"] == {"matched": 1}
    assert counts["MATCHED_NOT_JUDGED"] == {}
    md = report["_md"]
    assert "Matched join unresolved" in md
    assert "| MATCHED_JOIN_UNRESOLVED | matched | 1 |" in md
    assert (
        "| L1 | 1 | 1 | 0 | 0/1 (0.0%) | N/A (0/0) | 0 | 0 | 0 | 1 | 0/1 (0.0%) |" in md
    )


def test_untied_takeover_of_a_join_ambiguous_step_counts_against_precision(tmp_path):
    # Step 5 has two tied incident connections of its own. Another host connection's
    # match took a gateway record with step 5's tuple and time: a real error.
    view = with_extra(twin_view(), {"src_port": 51600}, MATCH, {"orig_src_port": 51542})
    report = corr(tmp_path, [view], l1_manifest())
    run = report["runs"][0]
    assert outcomes(report) == {"CONNECTION_JOIN_AMBIGUOUS": 1}
    assert verdicts(report) == {"MATCHED_NOT_IN_MANIFEST": 1}
    assert ratio(run["figures"]["precision"]) == (0, 1, 0.0)
    (extra,) = run["matched_not_in_manifest"]
    assert extra["connection_id"] == "conn-extra"
    assert extra["reason"] == (
        "its gateway record has the tuple of steps/5 within the tolerance"
    )
    assert [e["connection_id"] for e in run["matched_join_unresolved"]] == [
        "conn-000123"
    ]
    assert run["matched_not_judged"] == []


def test_takeover_inside_a_join_ambiguous_case_is_join_unresolved_with_a_note(
    tmp_path,
):
    # conn-000123 ties to steps 5 and 6 (join ambiguous). conn-extra is uniquely
    # tied to step 7 and credited, with the gateway record of conn-000123's match.
    manifest = l1_manifest()
    manifest["steps"].append(
        manifest["steps"][5] | {"end_utc": "2026-11-15T10:30:07.000Z"}
    )
    manifest["steps"].append(manifest["steps"][5] | {"src_port": 51600})
    view = with_extra(
        l1_view(),
        {"src_port": 51600},
        MATCH | {"gateway_connection_id": "gw:conn-00500"},
    )
    report = corr(tmp_path, [view], manifest)
    run = report["runs"][0]
    assert outcomes(report) == {"MATCHED": 1, "CONNECTION_JOIN_AMBIGUOUS": 2}
    # Only the credited match of step 7 is judged (its gateway tuple disagrees).
    assert verdicts(report) == {"TUPLE_DISAGREES": 1}
    assert ratio(run["figures"]["precision"]) == (0, 1, 0.0)
    assert run["matched_not_in_manifest"] == []
    (entry,) = run["matched_join_unresolved"]
    assert entry["connection_id"] == "conn-000123"
    assert entry["join_outcomes"] == ["CONNECTION_JOIN_AMBIGUOUS"]
    assert entry["gateway_note"] == (
        "its gateway record gw:conn-00500 is also the one credited to 0.json "
        "steps/7 (linux-vm-01:INC-20261115T103007-0001 conn-extra)"
    )
    figures = run["figures"]
    assert figures["matched_join_unresolved"] == 1
    assert figures["matched_join_unresolved_gateway_credited"] == 1
    assert report["total"]["matched_join_unresolved_gateway_credited"] == 1
    assert "1 with a gateway record credited to another connection" in report["_md"]


def test_pooled_totals_never_count_a_connection_as_judged_and_not_judged(tmp_path):
    # conn-extra is untied in both runs and uses run B's credited gateway record:
    # an error in run B, not judged in run A (no credited match, no fitting step).
    both, manifest_a, manifest_b = two_runs_one_incident()
    view = with_extra(
        matched_view(both),
        {"src_port": 51700},
        MATCH | {"gateway_connection_id": "gw:conn-000223"},
    )
    report = corr(tmp_path, [view], [manifest_a, manifest_b])
    run_a, run_b = report["runs"]
    assert [e["connection_id"] for e in run_a["matched_not_judged"]] == ["conn-extra"]
    assert [e["connection_id"] for e in run_b["matched_not_in_manifest"]] == [
        "conn-extra"
    ]
    total = report["total"]
    # Judged once (run B's error), never also counted as not judged.
    assert ratio(total["precision"]) == (1, 2, 0.5)
    assert total["precision_verdicts"]["MATCHED_NOT_IN_MANIFEST"] == 1
    assert total["matched_not_judged"] == 0
    assert total["outside_metrics"]["MATCHED_NOT_JUDGED"] == {}
    # conn-000123 is outside precision once, as MATCHED_JOIN_UNRESOLVED.
    assert total["matched_join_unresolved"] == 1
    assert total["outside_metrics"]["MATCHED_JOIN_UNRESOLVED"] == {"matched": 1}
    assert report["scenarios"]["L1"]["outside_metrics"]["MATCHED_NOT_JUDGED"] == {}
