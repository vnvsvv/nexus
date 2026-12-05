"""Incident builder, phase A4a: building one incident per fresh EngineMatch and the frozen-version protocol.

Events are synthetic or come from ``contracts/fixtures/rules``; every test follows the calling contract
(``graph.apply``, ``engine.evaluate``, ``builder.process``). Acknowledgements use test doubles: nothing here is durable
and nothing is delivered. No live sensor is involved.
"""
from __future__ import annotations

import dataclasses
import hashlib
import itertools
import json
import random
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml
from nexus_contracts import HostEvent, Incident, load_schema, validate_against_schema
from nexus_endpoint_core import EngineLimits, EngineResult, ProcessGraph, RuleEngine, load_rule, load_rules
from pydantic import ValidationError
from nexus_endpoint_core import incident as incident_module
from nexus_endpoint_core.incident import (MAX_EVIDENCE, MAX_PROCESS_NODES, BuilderStats, IncidentBuilder,
                                          IncidentBuilderError, IncidentFlushError, IncidentLimits, PendingVersion)
from nexus_endpoint_core.rules import RuleSet

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "contracts" / "rules"
FIXTURES = ROOT / "contracts" / "fixtures"
LIN, WIN = "linux-vm-01", "windows-vm-01"
NOW = datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc)
PY, BASH, CAT, CURL = "/usr/bin/python3", "/usr/bin/bash", "/usr/bin/cat", "/usr/bin/curl"
LAB_BIN = "/lab/bin/lab-test"
CMD = "C:\\Windows\\System32\\cmd.exe"
_ids = itertools.count(1)


@pytest.fixture(scope="module")
def shipped() -> RuleSet:
    return load_rules(RULES, strict=True)


# ------------------------------------------------------------------ builders
def stamp(offset: float) -> str:
    moment = NOW + timedelta(seconds=offset)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def ev(endpoint: str, etype: str, proc: str, t: float, parent: str | None = None, binary: str | None = None,
       **extra: Any) -> HostEvent:
    linux = endpoint == LIN
    body: dict[str, Any] = {
        "event_id": f"{endpoint}:evt-{next(_ids):012x}", "endpoint_id": endpoint, "os": "linux" if linux else "windows",
        "timestamp_utc": stamp(t), "event_type": etype, "process_instance_id": f"{endpoint}:{proc}",
        "pid": 100 + sum(map(ord, proc)), "binary": binary or (CURL if linux else CMD)}
    if parent is not None:
        body["parent_process_instance_id"] = f"{endpoint}:{parent}"
    if etype == "file_access":
        body["file"] = {"path": "/tmp/work.txt", "operation": "write"}
    if etype == "network_connect":
        body["network"] = {"protocol": "TCP", "src_ip": "192.168.10.10" if linux else "192.168.20.10",
                           "src_port": 50000, "dst_ip": "192.168.20.10" if linux else "192.168.10.10",
                           "dst_port": 8443, "direction": "outbound"}
    for key, value in extra.items():
        body[key] = {**body[key], **value} if key in ("file", "network") else value
    return HostEvent.model_validate(body)


def lin(etype: str, proc: str, t: float, parent: str | None = None, binary: str | None = None, **extra: Any) -> HostEvent:
    return ev(LIN, etype, proc, t, parent, binary, **extra)


def win(etype: str, proc: str, t: float, parent: str | None = None, binary: str | None = None, **extra: Any) -> HostEvent:
    return ev(WIN, etype, proc, t, parent, binary, **extra)


def fixture_events(name: str) -> list[HostEvent]:
    text = (FIXTURES / "rules" / f"{name}.events.jsonl").read_text(encoding="utf-8")
    return [HostEvent.model_validate(json.loads(line)) for line in text.splitlines() if line.strip()]


def counter_ids(endpoint: str = LIN):
    numbers = itertools.count(1)
    return lambda detected: f"{endpoint}:INC-{detected:%Y%m%dT%H%M%S}-{next(numbers):04d}"


class Pipe:
    """The calling contract: apply, evaluate, process. Keeps every result for inspection."""

    def __init__(self, rules: Any, endpoint: str = LIN, *, graph: ProcessGraph | None = None,
                 engine_limits: EngineLimits | None = None, **builder: Any) -> None:
        self.engine = RuleEngine(rules, endpoint_id=endpoint, limits=engine_limits)
        self.graph = graph if graph is not None else ProcessGraph()     # an empty graph is falsy (__len__)
        builder.setdefault("id_factory", counter_ids(endpoint))
        self.builder = IncidentBuilder(self.engine, os="linux" if endpoint == LIN else "windows", **builder)
        self.results: list[EngineResult] = []

    def feed(self, *events: HostEvent) -> list[EngineResult]:
        out = []
        for event in events:
            self.graph.apply(event)
            result = self.engine.evaluate(self.graph, event)
            self.builder.process(self.graph, event, result)
            out.append(result)
        self.results += out
        return out

    def matches(self):
        return [m for r in self.results for m in r.matches]

    def only_document(self) -> dict[str, Any]:
        (pending,) = self.builder.flush()
        return pending.to_dict()


def check(doc: dict[str, Any]) -> None:
    """Contract validity plus the A4a evidence invariants."""
    assert validate_against_schema("incident", doc) == []
    Incident.model_validate(doc)
    evidence = {item["event_id"]: item for item in doc["evidence"]}
    nodes = {node["process_instance_id"] for node in doc["process_nodes"]}
    assert len(evidence) == len(doc["evidence"]) <= MAX_EVIDENCE
    assert len(nodes) == len(doc["process_nodes"]) <= MAX_PROCESS_NODES
    for match in doc["rule_matches"]:
        for event_id in match["bindings"].values():
            assert evidence[event_id]["role"] == "matched"
    bound = {e for m in doc["rule_matches"] for e in m["bindings"].values()}
    assert {e for e, item in evidence.items() if item["role"] == "matched"} == bound
    for item in doc["evidence"]:
        event = item["event"]
        assert event["event_id"] == item["event_id"]
        assert event["process_instance_id"] in nodes
        assert not (event["event_type"] == "process_start" and (event["attributes"].get("placeholder") is True
                    or event["attributes"].get("identity_resolution") == "placeholder"))
    for rel in doc["relationships"]:
        assert rel["from"] in nodes
        if rel["type"] == "PARENT_OF":
            assert rel["to"] in nodes
        assert rel["evidence_event_ids"]              # docs/07 section 2.8: every edge cites included evidence
        assert set(rel["evidence_event_ids"]) <= set(evidence)
    connection_ids = [c["connection_id"] for c in doc["connections"]]
    assert len(connection_ids) == len(set(connection_ids))
    for connection in doc["connections"]:
        assert re.fullmatch(r"conn-[0-9a-f]{20}", connection["connection_id"])
        (event_id,) = connection["evidence_event_ids"]
        assert evidence[event_id]["event"]["event_type"] == "network_connect"
        assert connection["process_instance_id"] == evidence[event_id]["event"]["process_instance_id"]
    assert doc["root_process_instance_id"] in nodes
    assert [n for n in doc["process_nodes"] if n["role"] == "root"] == [
        n for n in doc["process_nodes"] if n["process_instance_id"] == doc["root_process_instance_id"]]


def gap_codes(doc: dict[str, Any]) -> list[str]:
    return [g["code"] for g in doc["gaps"]]


def l1(t0: float = 0.0, **attrs: dict) -> list[HostEvent]:
    """An NX-LIN-001 story: python3 -> bash -> cat (reads the canary), bash -> curl (connects out)."""
    return [lin("process_start", "py", t0, parent="login", binary=PY, attributes=attrs.get("py", {})),
            lin("process_start", "bash", t0 + 1, parent="py", binary=BASH),
            lin("process_start", "cat", t0 + 2, parent="bash", binary=CAT),
            lin("file_access", "cat", t0 + 2.1, parent="bash", binary=CAT,
                file={"path": "/lab/protected/confidential.txt", "operation": "read"}),
            lin("process_start", "curl", t0 + 3, parent="bash", binary=CURL),
            lin("network_connect", "curl", t0 + 4, parent="bash", binary=CURL, attributes=attrs.get("net", {}))]


def lab_run(t0: float = 0.0, parent: str | None = "login", **net: Any) -> list[HostEvent]:
    """An NX-LIN-003 story: a lab binary starts, then connects out (the rule requests terminate_process)."""
    return [lin("process_start", "bin", t0, parent=parent, binary=LAB_BIN),
            lin("network_connect", "bin", t0 + 1, parent=parent, binary=LAB_BIN, network=net)]


def scan(t0: float, n: int, proc: str = "scan", step: float = 0.1) -> list[HostEvent]:
    return [lin("network_connect", proc, t0 + i * step, parent="sh", binary=PY,
                network={"src_port": 40000 + i, "dst_port": 1000 + i}) for i in range(n)]


# ================================================================== building: the shipped fixtures
def test_nx_lin_001_fixture_structure_matches_the_incident_fixture(shipped):
    """Structure equals incident_linux_l1.json; evidence quality is asserted separately (below), because the fixture's
    ``gaps: []`` and its matched_at do not follow from the events it embeds."""
    events = fixture_events("NX-LIN-001")
    pipe = Pipe(shipped, agent_version="0.1.0")
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    fixture = json.loads((FIXTURES / "incident_linux_l1.json").read_text(encoding="utf-8"))
    for key in ("schema_version", "endpoint_id", "os", "status", "severity", "technique_ids", "root_process_instance_id",
                "process_nodes", "relationships", "evidence", "local_response", "related_incident_ids", "agent_version",
                "incident_version"):
        assert doc[key] == fixture[key], key
    assert [{k: v for k, v in c.items() if k != "connection_id"} for c in doc["connections"]] == \
        [{k: v for k, v in c.items() if k != "connection_id"} for c in fixture["connections"]]
    (ours,), (theirs,) = doc["rule_matches"], fixture["rule_matches"]
    assert {k: ours[k] for k in ("rule_id", "rule_version", "bindings")} == \
        {k: theirs[k] for k in ("rule_id", "rule_version", "bindings")}


def test_nx_lin_001_evidence_quality_follows_the_observed_events(shipped):
    events = fixture_events("NX-LIN-001")
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    # matched_at is the latest bound event time (RULE-FORMAT.md); the fixture's 10:30:07.000 is not derivable
    assert doc["rule_matches"][0]["matched_at_utc"] == doc["detected_at_utc"] == events[-1].timestamp_utc
    # exec-systemd-user never appears in the events: the root's parent is a placeholder, which is a gap
    assert doc["gaps"] == [{
        "code": "PARENT_NOT_OBSERVED",
        "message": "parent linux-vm-01:exec-systemd-user of the root linux-vm-01:exec-py01 was never observed "
                   "starting (placeholder)",
        "related": ["linux-vm-01:exec-systemd-user", "linux-vm-01:exec-py01"]}]
    assert doc["confidence"] == "high"          # the root's own parent is outside the matched path
    assert pipe.matches()[0].root_parent_is_placeholder is True


def test_nx_win_001_fixture(shipped):
    events = fixture_events("NX-WIN-001")
    expect = json.loads((FIXTURES / "rules" / "NX-WIN-001.expect.json").read_text(encoding="utf-8"))
    pipe = Pipe(shipped, WIN)
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    assert doc["root_process_instance_id"] == expect["root_process_instance_id"]
    assert [n["process_instance_id"] for n in doc["process_nodes"]] == expect["expected_process_instance_ids"]
    assert doc["rule_matches"][0]["bindings"] == expect["bindings"]
    assert [(e["event_id"], e["role"]) for e in doc["evidence"]] == [
        (events[0].event_id, "context"), *((events[i].event_id, "matched") for i in (1, 2, 3))]
    assert gap_codes(doc) == ["PARENT_NOT_OBSERVED", "FILE_READ_NOT_OBSERVABLE_ON_WINDOWS"]
    assert doc["gaps"][1]["related"] == [events[2].event_id]
    assert doc["confidence"] == "high"
    assert [r["type"] for r in doc["relationships"]] == ["PARENT_OF", "ACCESSED_FILE", "CONNECTED_TO"]


# ================================================================== building: rule kinds and metadata
def test_single_rule_with_a_response_request_claims_no_outcome(shipped):
    pipe = Pipe(shipped, WIN)
    pipe.feed(win("process_start", "shell", 0, binary=CMD),
              win("process_start", "lab", 1, parent="shell", binary="C:\\Lab\\bin\\lab-test.exe"))
    doc = pipe.only_document()
    check(doc)
    rule = shipped.get("NX-WIN-002")
    assert doc["rule_matches"][0]["rule_id"] == "NX-WIN-002"
    assert (doc["severity"], doc["technique_ids"], doc["title"]) == (rule.severity, list(rule.technique_ids), rule.title)
    response = doc["local_response"]
    assert response["action"] == "terminate_process" and response["status"] == "not_requested"
    assert response["target_process_instance_id"] == f"{WIN}:lab"
    assert "nothing was executed" in response["detail"] and "command_id" not in response
    assert doc["root_process_instance_id"] == f"{WIN}:shell"
    assert [n["role"] for n in doc["process_nodes"]] == ["root", "matched"]


def test_sequence_with_a_response_and_its_bound_process(shipped):
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "login", 0, binary=BASH), *lab_run(1))
    doc = pipe.only_document()
    check(doc)
    assert doc["local_response"]["target_process_instance_id"] == f"{LIN}:bin"
    assert doc["local_response"]["status"] == "not_requested"
    assert doc["root_process_instance_id"] == f"{LIN}:login"


def test_threshold_incident_binds_every_counted_port_with_a_connection_each(shipped):
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "sh", 0, binary=BASH), lin("process_start", "scan", 0.5, parent="sh", binary=PY),
              *scan(1, 15))
    (match,) = pipe.matches()
    assert match.distinct_count == 15 and len(match.bindings) == 15
    doc = pipe.only_document()
    check(doc)
    matched = [e for e in doc["evidence"] if e["role"] == "matched"]
    assert len(matched) == 15
    assert sorted(c["dst_port"] for c in doc["connections"]) == list(range(1000, 1015))
    assert {c["connection_id"] for c in doc["connections"]} == {
        "conn-" + hashlib.sha256(e["event_id"].encode()).hexdigest()[:20] for e in matched}
    assert sum(r["type"] == "CONNECTED_TO" for r in doc["relationships"]) == 15
    assert doc["root_process_instance_id"] == f"{LIN}:sh"
    assert [e["event"]["event_type"] for e in doc["evidence"] if e["role"] == "context"] == ["process_start"] * 2
    assert doc["confidence"] == "high" and doc["severity"] == "medium" and doc["technique_ids"] == ["T1046"]
    assert pipe.builder.stats().threshold_values_unwitnessed == 0


def test_threshold_capacity_with_default_limits_stays_far_below_the_contract(shipped):
    """A fresh threshold match binds min_distinct values (plus a duplicate trigger at most); a repeat at most
    max_values_per_key + 1 = 33 events with the default limits. Both are far below the 200-event incident."""
    pipe = Pipe(shipped, strict=False)
    pipe.feed(lin("process_start", "scan", 0, binary=PY), *scan(1, 60, step=0.05))
    doc = pipe.only_document()
    check(doc)
    assert len(doc["rule_matches"][0]["bindings"]) == 15
    largest = max(len(m.bindings) for r in pipe.results for m in r.suppressed)
    assert largest == pipe.engine.limits.max_values_per_key == 32       # in order, the trigger is its value's witness
    assert largest <= pipe.engine.limits.max_values_per_key + 1 < MAX_EVIDENCE
    assert "EVIDENCE_TRUNCATED" not in gap_codes(doc)
    # A4b-B: the 16th..60th ports are repeats; they are merged as context instead of being refused (A4a: unsupported)
    assert (pipe.builder.stats().repeats_unsupported, pipe.builder.stats().repeats_merged) == (0, 45)


def test_engine_side_threshold_truncation_of_a_fresh_match_is_reported(shipped):
    """A fresh match is truncated by the engine only when it fires on a window that already holds more values than
    max_threshold_bindings, which needs a lost suppression entry. The builder then says so instead of presenting the
    kept witnesses as the whole story."""
    limits = EngineLimits(max_suppression_entries=1, max_threshold_bindings=16)
    pipe = Pipe(shipped, engine_limits=limits, strict=False)
    a_ports = [lin("network_connect", "a", 1 + 0.01 * i, binary=PY, network={"src_port": 41000 + i, "dst_port": 1000 + i})
               for i in range(21)]
    b_ports = [lin("network_connect", "b", 1.3 + 0.01 * i, binary=PY, network={"src_port": 42000 + i, "dst_port": 1000 + i})
               for i in range(15)]
    pipe.feed(lin("process_start", "a", 0, binary=PY), *a_ports, lin("process_start", "b", 0.5, binary=PY), *b_ports)
    assert pipe.engine.stats().suppression_evicted == 1      # b's detection pushed out a's suppression entry
    pipe.feed(lin("network_connect", "a", 1.5, binary=PY, network={"src_port": 41100, "dst_port": 1021}))
    first, second, third = pipe.matches()
    assert (len(first.bindings), len(second.bindings), len(third.bindings)) == (15, 15, 16)
    assert third.distinct_count == 22 and pipe.engine.stats().threshold_bindings_truncated >= 1   # repeats count too
    documents = [p.to_dict() for p in pipe.builder.flush()]
    for doc in documents:
        check(doc)
    # A4b-B: the third detection has root a, like the first, so it is a second rule match of a's incident (A4a: a third
    # incident); b has its own root and its own incident.
    assert [len(doc["rule_matches"]) for doc in documents] == [2, 1]
    assert ["EVIDENCE_TRUNCATED" in gap_codes(doc) for doc in documents] == [True, False]
    (gap,) = [g for g in documents[0]["gaps"] if g["code"] == "EVIDENCE_TRUNCATED"]
    assert gap["related"] == ["NX-LIN-002"]
    assert gap["message"].startswith("6 of the 22 counted values of network.dst_port have no witness")
    assert len([e for e in documents[0]["evidence"] if e["role"] == "matched"]) == 22    # the union: ports 1000..1014 (first match) and 1006..1021 (third, capped at 16)
    assert pipe.builder.stats().threshold_values_unwitnessed == 1
    assert documents[0]["confidence"] == "high"              # the threshold is still proven


def lost_suppression_pipe(shipped, cap: int) -> Pipe:
    """Process a scans ports 1000..1015 (1003 stamped late at 1.005), then b's detection takes the only suppression
    slot, so a's next counting event is judged as a fresh detection on a window that already holds 16 values."""
    pipe = Pipe(shipped, engine_limits=EngineLimits(max_suppression_entries=1, max_threshold_bindings=cap), strict=False)
    a_ports = [lin("network_connect", "a", 1.005 if i == 0 else 1 + 0.01 * i, binary=PY,
                   network={"src_port": 41000 + i, "dst_port": 1000 + i}) for i in range(16)]
    b_ports = [lin("network_connect", "b", 1.3 + 0.01 * i, binary=PY, network={"src_port": 42000 + i, "dst_port": 1000 + i})
               for i in range(15)]
    pipe.feed(lin("process_start", "a", 0, binary=PY), *a_ports, lin("process_start", "b", 0.5, binary=PY), *b_ports)
    assert pipe.engine.stats().suppression_evicted == 1
    return pipe


def test_exactly_reaching_the_binding_cap_is_not_reported_as_truncation(shipped):
    """Review counterexample: 16 bindings with max_threshold_bindings=16, nothing cut by the engine."""
    pipe = lost_suppression_pipe(shipped, cap=16)
    pipe.feed(lin("network_connect", "a", 1.5, binary=PY, network={"src_port": 41100, "dst_port": 1003}))
    third = pipe.matches()[-1]
    assert (len(third.bindings), third.distinct_count) == (16, 16)
    assert pipe.engine.stats().threshold_bindings_truncated == 0
    doc = next(d for d in (p.to_dict() for p in pipe.builder.flush()) if d["root_process_instance_id"].endswith(":a"))      # A4b-B: the third detection (root a) is a second rule match of a's incident
    check(doc)
    assert len(doc["rule_matches"]) == 2
    assert "EVIDENCE_TRUNCATED" not in gap_codes(doc)
    assert pipe.builder.stats().threshold_values_unwitnessed == 0


def test_a_redundant_trigger_witness_is_not_a_missing_value(shipped):
    """A late event of an already witnessed value (port 1000 at 1.000, before its witness at 1.005) triggers.

    With the default cap the engine binds 16 witnesses plus the trigger: 17 events for 16 values. With a cap of 16 it
    cuts the oldest other witness, which is port 1000's own (1.005): the engine counts a truncation, yet every counted
    value keeps a witness, so A4a reports nothing. A4a cannot see such a cut, and does not claim to."""
    for cap, bound, truncations in ((200, 17, 0), (16, 16, 1)):
        pipe = lost_suppression_pipe(shipped, cap=cap)
        late = lin("network_connect", "a", 1.0, binary=PY, network={"src_port": 41200, "dst_port": 1000})
        pipe.feed(late)
        third = pipe.matches()[-1]
        assert (len(third.bindings), third.distinct_count) == (bound, 16), cap
        assert third.trigger_event_id == late.event_id
        assert pipe.engine.stats().threshold_bindings_truncated == truncations, cap
        doc = next(d for d in (p.to_dict() for p in pipe.builder.flush()) if d["root_process_instance_id"].endswith(":a"))      # A4b-B: merged into a's incident
        check(doc)
        assert len(doc["rule_matches"]) == 2
        assert "EVIDENCE_TRUNCATED" not in gap_codes(doc), cap
        ports = [e["event"]["network"]["dst_port"] for e in doc["evidence"] if e["role"] == "matched"]
        assert len(set(ports)) == 16


def test_witnessed_values_use_the_engine_canonicalization(shipped, tmp_path):
    """Two spellings of one IPv6 address, and two cases of one Windows name, are one counted value each."""
    def variant(base: str, threshold: dict) -> Any:
        data = yaml.safe_load((RULES / f"{base}.yaml").read_text(encoding="utf-8"))
        data["threshold"] = threshold
        path = tmp_path / f"{base}.yaml"
        path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        return load_rule(path)

    ips = variant("NX-LIN-002", {"event_type": "network_connect", "where": {"network.direction": {"equals": "outbound"}},
                                 "scope": "process", "distinct_field": "network.dst_ip", "min_distinct": 3,
                                 "window_seconds": 10})
    pipe = Pipe([ips])
    pipe.feed(lin("process_start", "p", 0, binary=PY),
              *(lin("network_connect", "p", 1 + 0.1 * i, binary=PY, network={"dst_ip": ip})
                for i, ip in enumerate(["2001:db8::1", "2001:db8::2", "2001:db8::3"])))
    (match,) = pipe.matches()
    respelled = lin("network_connect", "p", 1.05, binary=PY, network={"dst_ip": "2001:db8:0:0:0:0:0:1"})
    widened = dataclasses.replace(match, bindings={**match.bindings, "hit_004": respelled.event_id},
                                  events={**match.events, "hit_004": respelled})
    assert IncidentBuilder._unwitnessed_values(widened, list(widened.events.values())) == 0     # 4 events, 3 values

    names = variant("NX-WIN-003", {"event_type": "dns_query", "where": {"dns.query": {"endswith_any": [".lab"]}},
                                   "scope": "process", "distinct_field": "dns.query", "min_distinct": 3,
                                   "window_seconds": 10})
    pipe = Pipe([names], WIN)
    pipe.feed(*(win("dns_query", "q", 1 + 0.1 * i, dns={"query": q}) for i, q in enumerate(["a.lab", "b.lab", "c.lab"])))
    (match,) = pipe.matches()
    upper = win("dns_query", "q", 1.05, dns={"query": "A.LAB"})
    widened = dataclasses.replace(match, bindings={**match.bindings, "hit_004": upper.event_id},
                                  events={**match.events, "hit_004": upper})
    assert IncidentBuilder._unwitnessed_values(widened, list(widened.events.values())) == 0
    fewer = dataclasses.replace(match, bindings=dict(list(match.bindings.items())[1:]),
                                events=dict(list(match.events.items())[1:]))
    assert IncidentBuilder._unwitnessed_values(fewer, list(fewer.events.values())) == 1


def test_the_rejected_startup_guard_is_not_needed(shipped):
    """max_threshold_bindings < max_values_per_key + 1 is a valid engine configuration: the builder accepts it and
    reports a capped match per incident instead of refusing to start."""
    limits = EngineLimits(max_threshold_keys=16, max_values_per_key=300, max_threshold_bindings=200)
    engine = RuleEngine(shipped, endpoint_id=LIN, limits=limits)
    IncidentBuilder(engine, os="linux")


# ================================================================== building: roots, parents, identity
def test_placeholder_bound_process_is_inferred_identity_and_medium(shipped):
    """The connecting process's start was never seen, so it is a placeholder (docs/02 section 1: at most medium)."""
    pipe = Pipe(shipped, strict=False)
    pipe.feed(*scan(1, 15))                                   # 'scan' never started: a placeholder
    doc = pipe.only_document()
    check(doc)
    assert doc["root_process_instance_id"] == f"{LIN}:scan"
    assert {n["process_instance_id"]: n["placeholder"] for n in doc["process_nodes"]} == {f"{LIN}:scan": True}
    assert gap_codes(doc) == ["PARENT_NOT_OBSERVED", "IDENTITY_INFERRED"]
    assert doc["confidence"] == "medium"


def test_placeholder_on_the_lineage_path_lowers_confidence(shipped):
    events = l1()
    hidden = lin("dns_query", "mid", 0.5, parent="py", binary="<unknown>", dns={"query": "lab.local"})
    events[1] = lin("process_start", "bash", 1, parent="mid", binary=BASH)   # bash -> mid (placeholder) -> py
    pipe = Pipe(shipped)
    pipe.feed(events[0], hidden, *events[1:])
    doc = pipe.only_document()
    check(doc)
    ids = [n["process_instance_id"] for n in doc["process_nodes"]]
    assert f"{LIN}:mid" in ids
    assert {(r["from"], r["to"], r["basis"]) for r in doc["relationships"] if r["type"] == "PARENT_OF"} >= {
        (f"{LIN}:py", f"{LIN}:mid", "inferred"), (f"{LIN}:mid", f"{LIN}:bash", "inferred")}   # mid is a placeholder
    assert ("IDENTITY_INFERRED", [f"{LIN}:mid"]) in [(g["code"], g["related"]) for g in doc["gaps"]]
    assert any(g["code"] == "PARENT_NOT_OBSERVED" and g["related"] == [f"{LIN}:mid", f"{LIN}:bash"] for g in doc["gaps"])
    assert doc["confidence"] == "medium"


def test_root_parent_missing_from_the_graph_is_a_gap(shipped):
    graph = ProcessGraph(max_nodes=2, auto_gc_interval=0)
    pipe = Pipe(shipped, graph=graph)
    pipe.feed(lin("process_start", "login", 0, binary=BASH), lin("process_start", "bin", 1, parent="login", binary=LAB_BIN),
              lin("process_exit", "login", 1.5, binary=BASH), lin("process_start", "other", 1.6, binary=BASH))
    graph.gc()                                                # forced eviction: the exited parent goes first
    assert graph.get(f"{LIN}:login") is None
    pipe.feed(lin("network_connect", "bin", 2, parent="login", binary=LAB_BIN))
    (match,) = pipe.matches()
    assert match.root_parent_missing is True
    doc = pipe.only_document()
    check(doc)
    assert doc["gaps"][0]["code"] == "PARENT_NOT_OBSERVED" and "not in the process graph" in doc["gaps"][0]["message"]
    assert doc["confidence"] == "high"


def test_unresolved_ancestry_of_the_root_is_reported_without_an_event_id(shipped):
    pipe = Pipe(shipped)
    start = lin("process_start", "bin", 0, binary=LAB_BIN,
                attributes={"identity_resolution": "native", "parent_unresolved": "sensor_task_walk"})
    pipe.feed(start, lin("network_connect", "bin", 1, binary=LAB_BIN))
    doc = pipe.only_document()
    check(doc)
    (gap,) = doc["gaps"]
    assert gap["code"] == "PARENT_NOT_OBSERVED" and "sensor_task_walk" in gap["message"]
    assert gap["related"] == [f"{LIN}:bin"]
    assert doc["confidence"] == "high"


def test_unresolved_ancestry_later_established_is_a_historical_note(shipped):
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "login", 0, binary=BASH),
              lin("process_start", "bin", 1, binary=LAB_BIN, attributes={"parent_unresolved": "conflicting_sensor_parent"}),
              lin("network_connect", "bin", 2, parent="login", binary=LAB_BIN))   # the parent link arrives here
    doc = pipe.only_document()
    check(doc)
    assert doc["root_process_instance_id"] == f"{LIN}:login"
    assert any(g["code"] == "OTHER" and "conflicting_sensor_parent" in g["message"] for g in doc["gaps"])
    # The parent is not reported as missing or unresolved (README, "Unresolved ancestry", last row). The one ancestry
    # gap left says only that the link rests on a non-start event, because bin's start names no parent.
    (gap,) = [g for g in doc["gaps"] if g["code"] == "PARENT_NOT_OBSERVED" and f"{LIN}:bin" in g["related"]]
    assert gap["message"] == (f"the process start of {LIN}:bin does not name this parent: its link to {LIN}:login rests "
                              "on a network_connect event")
    assert parent_edges(doc)[("login", "bin")]["basis"] == "inferred"


def test_inferred_identity_of_a_bound_event(shipped):
    pipe = Pipe(shipped)
    events = l1(net={"identity_resolution": "pid_start_time"})
    pipe.feed(lin("process_start", "login", -1, binary="/usr/lib/systemd/systemd"), *events)
    doc = pipe.only_document()
    check(doc)
    net = events[-1].event_id
    assert ("IDENTITY_INFERRED", [net, f"{LIN}:curl"]) in [(g["code"], g["related"]) for g in doc["gaps"]]
    (edge,) = [r for r in doc["relationships"] if r["type"] == "CONNECTED_TO"]
    assert edge["basis"] == "inferred" and "pid_start_time" in edge["note"]
    assert doc["confidence"] == "medium"


def test_seeded_placeholder_starts_are_never_evidence(shipped):
    """A psutil-seeded process (synthetic start event) scans: it is bound, but its seeded start is not evidence."""
    pipe = Pipe(shipped, WIN, strict=False)
    seed = win("process_start", "seeded", 0, binary="C:\\Lab\\bin\\scan.exe",
               attributes={"identity_resolution": "placeholder"})
    ports = [win("network_connect", "seeded", 1 + 0.01 * i, binary="C:\\Lab\\bin\\scan.exe",
                 network={"src_port": 41000 + i, "dst_port": 1000 + i}) for i in range(15)]
    pipe.feed(seed, *ports)
    doc = pipe.only_document()
    check(doc)
    assert seed.event_id not in {e["event_id"] for e in doc["evidence"]}
    assert len(doc["evidence"]) == 15
    assert doc["process_nodes"][0]["placeholder"] is True
    assert "IDENTITY_INFERRED" in gap_codes(doc) and doc["confidence"] == "medium"


# ================================================================== building: process set, evidence, caps
def test_descendants_within_depth_and_window_are_context(shipped):
    """NX-LIN-003: max_descendant_depth 2 and a 30 s window around the bound events (0 s and 25 s)."""
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN),
              lin("process_start", "kid", 0.5, parent="bin", binary=CAT),
              lin("process_start", "grandkid", 0.6, parent="kid", binary=CAT),
              lin("process_start", "too-deep", 0.7, parent="grandkid", binary=CAT),
              lin("file_access", "kid", 0.8, parent="bin", binary=CAT),
              lin("network_connect", "bin", 25, binary=LAB_BIN))
    doc = pipe.only_document()
    check(doc)
    roles = {n["process_instance_id"]: n["role"] for n in doc["process_nodes"]}
    assert roles == {f"{LIN}:bin": "root", f"{LIN}:kid": "context", f"{LIN}:grandkid": "context"}
    assert [e["event"]["event_type"] for e in doc["evidence"]] == [
        "process_start", "process_start", "process_start", "file_access", "network_connect"]
    assert {(r["from"], r["to"]) for r in doc["relationships"] if r["type"] == "PARENT_OF"} == {
        (f"{LIN}:bin", f"{LIN}:kid"), (f"{LIN}:kid", f"{LIN}:grandkid")}


def test_events_after_the_match_are_not_added_in_a4a(shipped):
    pipe = Pipe(shipped)
    pipe.feed(*lab_run(0, parent=None))
    pipe.feed(lin("process_start", "after", 2, parent="bin", binary=CAT),
              lin("file_access", "bin", 3, binary=LAB_BIN))
    doc = pipe.only_document()
    assert [n["process_instance_id"] for n in doc["process_nodes"]] == [f"{LIN}:bin"]
    assert len(doc["evidence"]) == 2


def test_process_set_truncation_is_deterministic_and_reported(shipped):
    def run() -> dict[str, Any]:
        pipe = Pipe(shipped)
        kids = [lin("process_start", f"kid{i:02d}", 0.1 + i * 0.01, parent="bin", binary=CAT) for i in range(60)]
        pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN), *kids, lin("network_connect", "bin", 2, binary=LAB_BIN))
        return pipe.only_document()

    doc = run()
    check(doc)
    assert len(doc["process_nodes"]) == MAX_PROCESS_NODES
    assert [n["process_instance_id"] for n in doc["process_nodes"]][1:] == [f"{LIN}:kid{i:02d}" for i in range(49)]
    (gap,) = [g for g in doc["gaps"] if g["code"] == "PROCESS_SET_TRUNCATED"]
    assert gap["message"].startswith("11 ")
    assert doc["confidence"] == "high"
    assert pipe_stats_truncated(doc)
    second = run()                                            # same story, fresh event ids: same shape
    assert [n["process_instance_id"] for n in second["process_nodes"]] == [n["process_instance_id"]
                                                                          for n in doc["process_nodes"]]
    assert len(second["evidence"]) == len(doc["evidence"]) == 1 + 49 + 1


def pipe_stats_truncated(doc: dict[str, Any]) -> bool:
    """Evidence of the dropped processes is dropped with them."""
    nodes = {n["process_instance_id"] for n in doc["process_nodes"]}
    return all(e["event"]["process_instance_id"] in nodes for e in doc["evidence"])


def test_evidence_truncation_keeps_every_bound_event_and_the_earliest_context(shipped):
    pipe = Pipe(shipped)
    files = [lin("file_access", "bin", 0.1 + i * 0.01, binary=LAB_BIN, file={"path": f"/tmp/f{i:03d}", "operation": "write"})
             for i in range(250)]
    start = lin("process_start", "bin", 0, binary=LAB_BIN)
    net = lin("network_connect", "bin", 5, binary=LAB_BIN)
    pipe.feed(start, *files, net)
    doc = pipe.only_document()
    check(doc)
    ids = [e["event_id"] for e in doc["evidence"]]
    assert len(ids) == MAX_EVIDENCE
    assert {start.event_id, net.event_id} <= set(ids)
    assert ids[1:-1] == [f.event_id for f in files[:198]]
    (gap,) = [g for g in doc["gaps"] if g["code"] == "EVIDENCE_TRUNCATED"]
    assert gap["message"].startswith("52 ")
    assert pipe.builder.stats().evidence_truncated == 1
    assert sum(r["type"] == "ACCESSED_FILE" for r in doc["relationships"]) == 198


def test_connection_with_an_unparsable_address_is_omitted_with_a_gap(shipped):
    pipe = Pipe(shipped)
    pipe.feed(*lab_run(0, parent=None, src_ip="not-an-ip"))
    doc = pipe.only_document()
    check(doc)
    assert doc["connections"] == []
    assert any(g["code"] == "OTHER" and "do not parse" in g["message"] for g in doc["gaps"])
    assert pipe.builder.stats().connections_omitted == 1
    assert [r["type"] for r in doc["relationships"]] == ["CONNECTED_TO"]


def test_connection_ids_are_stable_for_the_same_event(shipped):
    events = fixture_events("NX-LIN-001")
    ids = []
    for _ in range(2):
        pipe = Pipe(shipped)
        pipe.feed(*events)
        ids.append(pipe.only_document()["connections"][0]["connection_id"])
    assert ids[0] == ids[1] == "conn-" + hashlib.sha256(events[-1].event_id.encode()).hexdigest()[:20]


def test_inbound_connection_is_listed_without_a_connected_to_edge(shipped):
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN),
              lin("network_connect", "bin", 0.5, binary=LAB_BIN, network={"direction": "inbound", "src_port": 9000}),
              lin("network_connect", "bin", 1, binary=LAB_BIN))
    doc = pipe.only_document()
    check(doc)
    assert sorted(c["direction"] for c in doc["connections"]) == ["inbound", "outbound"]
    assert [r["type"] for r in doc["relationships"]] == ["CONNECTED_TO"]


def test_contract_caps_are_the_schema_caps():
    schema = load_schema("incident")
    assert schema["properties"]["process_nodes"]["maxItems"] == MAX_PROCESS_NODES
    assert schema["properties"]["evidence"]["maxItems"] == MAX_EVIDENCE


# ================================================================== building: unrepresentable and unsupported input
def test_bound_process_missing_from_the_graph_is_unrepresentable(shipped):
    pipe = Pipe(shipped)
    pipe.feed(*l1()[:-1])
    net = l1()[-1]
    pipe.graph.apply(net)
    result = pipe.engine.evaluate(pipe.graph, net)
    assert result.matches
    with pytest.raises(IncidentBuilderError, match="cannot be represented"):
        pipe.builder.process(ProcessGraph(), net, result)
    assert pipe.builder.state_sizes()["incidents"] == 0 and pipe.builder.stats() == BuilderStats()

    lenient = IncidentBuilder(pipe.engine, os="linux", strict=False)
    lenient.process(ProcessGraph(), net, result)
    assert lenient.stats().matches_unrepresentable == 1 and lenient.flush() == ()


def test_binding_without_its_event_is_unrepresentable(shipped):
    pipe = Pipe(shipped)
    events = l1()
    pipe.feed(*events[:-1])
    pipe.graph.apply(events[-1])
    result = pipe.engine.evaluate(pipe.graph, events[-1])
    (match,) = result.matches
    partial = dataclasses.replace(match, events={k: v for k, v in match.events.items() if k != "read"})
    with pytest.raises(IncidentBuilderError, match="no bound event"):
        pipe.builder.process(pipe.graph, events[-1], EngineResult(matches=(partial,)))
    assert pipe.builder.incident_ids() == ()


def test_one_bad_match_in_a_result_commits_nothing_in_strict_mode(shipped):
    pipe = Pipe(shipped)
    events = l1()
    pipe.feed(*events[:-1])
    pipe.graph.apply(events[-1])
    result = pipe.engine.evaluate(pipe.graph, events[-1])
    (good,) = result.matches
    bad = dataclasses.replace(good, events={k: v for k, v in good.events.items() if k != "net"})
    with pytest.raises(IncidentBuilderError):
        pipe.builder.process(pipe.graph, events[-1], EngineResult(matches=(good, bad)))
    assert pipe.builder.incident_ids() == () and pipe.builder.stats() == BuilderStats()

    lenient = IncidentBuilder(pipe.engine, os="linux", id_factory=counter_ids(), strict=False)
    lenient.process(pipe.graph, events[-1], EngineResult(matches=(bad, good)))
    assert len(lenient.incident_ids()) == 1
    assert (lenient.stats().matches_unrepresentable, lenient.stats().incidents_created) == (1, 1)
    check(lenient.flush()[0].to_dict())


def test_suppressed_match_is_merged_as_context_in_both_modes(shipped):
    """A4a refused a repeat (strict) or counted it unsupported; A4b-B adds its evidence to the incident as context."""
    for strict in (True, False):
        pipe = Pipe(shipped, strict=strict)
        pipe.feed(lin("process_start", "scan", 0, binary=PY), *scan(1, 18))
        stats = pipe.builder.stats()
        assert (stats.repeats_unsupported, stats.repeats_merged, stats.incidents_created) == (0, 3, 1)
        (pending,) = pipe.builder.flush()
        doc = pending.to_dict()
        check(doc)
        assert len([e for e in doc["evidence"] if e["role"] == "matched"]) == 15      # a repeat binds nothing
        assert len(doc["rule_matches"]) == 1 and len(doc["evidence"]) == 19      # 15 + 3 repeat events + the start


def two_match_result(pipe: Pipe) -> tuple[HostEvent, EngineResult]:
    """One evaluate result with two fresh NX-LIN-001 matches: nested interpreters under a deep chain climb to two
    different roots (max_ancestors 3 from py2 stops one generation below the climb from py1)."""
    chain = [lin("process_start", f"g{i}", -1 + 0.1 * i, parent=f"g{i - 1}" if i else None, binary="/usr/bin/env")
             for i in range(4)]
    for event in chain:
        pipe.graph.apply(event)
        pipe.engine.evaluate(pipe.graph, event)
    events = [lin("process_start", "py1", 0, parent="g3", binary=PY),
              lin("process_start", "py2", 0.5, parent="py1", binary=PY),
              lin("process_start", "bash", 1, parent="py2", binary=BASH),
              lin("process_start", "cat", 2, parent="bash", binary=CAT),
              lin("file_access", "cat", 2.1, parent="bash", binary=CAT,
                  file={"path": "/lab/protected/confidential.txt", "operation": "read"}),
              lin("process_start", "curl", 3, parent="bash", binary=CURL)]
    for event in events:
        pipe.graph.apply(event)
        pipe.engine.evaluate(pipe.graph, event)
    net = lin("network_connect", "curl", 4, parent="bash", binary=CURL)
    pipe.graph.apply(net)
    result = pipe.engine.evaluate(pipe.graph, net)
    assert len(result.matches) == 2
    return net, result


def test_strict_capacity_refuses_the_whole_call_and_changes_nothing(shipped):
    pipe = Pipe(shipped, limits=IncidentLimits(max_incidents=1))
    net, result = two_match_result(pipe)
    before = (pipe.builder.incident_ids(), pipe.builder.stats(), pipe.builder._newest)
    with pytest.raises(IncidentBuilderError, match="max_incidents=1"):
        pipe.builder.process(pipe.graph, net, result)
    assert (pipe.builder.incident_ids(), pipe.builder.stats(), pipe.builder._newest) == before
    assert pipe.builder.flush() == ()


def test_lenient_capacity_drops_counts_and_logs_and_room_returns_after_release(shipped, caplog):
    pipe = Pipe(shipped, WIN, limits=IncidentLimits(max_incidents=1, close_grace_seconds=0), strict=False)
    pipe.feed(win("process_start", "a", 0, binary="C:\\Lab\\bin\\a.exe"))
    with caplog.at_level("ERROR", logger="nexus_endpoint_core.incident"):
        pipe.feed(win("process_start", "b", 1, binary="C:\\Lab\\bin\\b.exe"))
    assert pipe.builder.stats().matches_dropped_capacity == 1 and len(pipe.builder.incident_ids()) == 1
    assert any("dropped" in r.getMessage() and f"{WIN}:b" in r.getMessage() for r in caplog.records)
    for pending in pipe.builder.flush():
        pipe.builder.ack(pending)
    pipe.feed(win("process_start", "tick", 61, binary=CMD))       # watermark passes the 60 s window
    (closed,) = pipe.builder.flush()
    assert closed.status == "closed"
    pipe.builder.ack(closed)
    assert pipe.builder.incident_ids() == ()
    pipe.feed(win("process_start", "c", 62, binary="C:\\Lab\\bin\\c.exe"))
    assert len(pipe.builder.incident_ids()) == 1


def test_lenient_capacity_keeps_what_fits_from_one_result(shipped):
    pipe = Pipe(shipped, limits=IncidentLimits(max_incidents=1), strict=False)
    net, result = two_match_result(pipe)
    pipe.builder.process(pipe.graph, net, result)
    assert len(pipe.builder.incident_ids()) == 1 and pipe.builder.stats().matches_dropped_capacity == 1


def test_construction_checks(shipped):
    engine = RuleEngine(shipped, endpoint_id=LIN)
    with pytest.raises(ValueError, match="endpoint_id"):
        IncidentBuilder(RuleEngine(shipped), os="linux")
    with pytest.raises(ValueError, match="os"):
        IncidentBuilder(engine, os="macos")
    with pytest.raises(TypeError):
        IncidentBuilder(object(), os="linux")
    for bad in ({"max_incidents": 0}, {"remembered_ids": -1}, {"close_grace_seconds": -1},
                {"idle_close_seconds": 1, "close_grace_seconds": 2}):
        with pytest.raises(ValueError):
            IncidentLimits(**bad)
    with pytest.raises(TypeError, match="agent_version"):
        IncidentBuilder(engine, os="linux", agent_version=123)                # type: ignore[arg-type]


def test_invalid_id_factory_output_is_refused_before_any_change(shipped):
    for factory in (lambda d: "INC-1", lambda d: f"{WIN}:INC-1", lambda d: f"{LIN}:inc-1"):
        pipe = Pipe(shipped, id_factory=factory)
        with pytest.raises(IncidentBuilderError, match="invalid incident id"):
            pipe.feed(*fixture_events("NX-LIN-001"))
        assert pipe.builder.incident_ids() == ()
    pipe = Pipe(shipped, WIN, id_factory=lambda d: f"{WIN}:INC-SAME")
    pipe.feed(win("process_start", "first", 0, binary="C:\\Lab\\bin\\a.exe"))
    with pytest.raises(IncidentBuilderError, match="in use or was released"):
        pipe.feed(win("process_start", "second", 1, binary="C:\\Lab\\bin\\b.exe"))
    assert len(pipe.builder.incident_ids()) == 1


def release_all(pipe: Pipe, store: dict) -> None:
    for _ in range(2):
        for pending in pipe.builder.flush():
            store[(pending.incident_id, pending.version)] = pending.document
            pipe.builder.ack(pending)


def test_a_released_id_is_not_issued_again(shipped):
    """Review counterexample M1: a factory keyed on the detection second used to reissue a released id, putting a
    second, different version 1 under it."""
    store: dict[tuple[str, int], bytes] = {}
    pipe = Pipe(shipped, WIN, id_factory=lambda d: f"{WIN}:INC-{d:%Y%m%dT%H%M%S}",
                limits=IncidentLimits(close_grace_seconds=0))
    pipe.feed(win("process_start", "x", 0, binary="C:\\Lab\\bin\\x.exe"))
    release_all(pipe, store)
    pipe.feed(win("process_start", "tick", 61, binary=CMD))
    release_all(pipe, store)
    assert pipe.builder.incident_ids() == () and len(store) == 2
    before = pipe.builder.stats()
    with pytest.raises(IncidentBuilderError, match="in use or was released"):
        pipe.feed(win("process_start", "y", 0.4, binary="C:\\Lab\\bin\\y.exe"))     # same detection second
    assert pipe.builder.incident_ids() == () and pipe.builder.stats() == before


def test_the_released_id_horizon_is_bounded(shipped):
    pipe = Pipe(shipped, WIN, id_factory=lambda d: f"{WIN}:INC-{d:%Y%m%dT%H%M%S}",
                limits=IncidentLimits(close_grace_seconds=0, remembered_ids=1))
    store: dict[tuple[str, int], bytes] = {}
    for t in (0, 100):                                         # two released incidents; only the last one is remembered
        pipe.feed(win("process_start", f"x{t}", t, binary="C:\\Lab\\bin\\x.exe"))
        release_all(pipe, store)
        pipe.feed(win("process_start", f"tick{t}", t + 61, binary=CMD))
        release_all(pipe, store)
    assert len(pipe.builder._released) == 1
    with pytest.raises(IncidentBuilderError):
        pipe.feed(win("process_start", "again100", 100.2, binary="C:\\Lab\\bin\\x.exe"))
    pipe.feed(win("process_start", "again0", 0.2, binary="C:\\Lab\\bin\\x.exe"))   # beyond the horizon: the factory's job
    assert len(pipe.builder.incident_ids()) == 1


def test_a_colliding_default_draw_is_redrawn(shipped, monkeypatch):
    draws = iter(["0123456789abcdef", "0123456789abcdef", "fedcba9876543210"])
    monkeypatch.setattr(incident_module.secrets, "token_hex", lambda n: next(draws))
    pipe = Pipe(shipped, WIN, id_factory=None)
    pipe.feed(win("process_start", "a", 0, binary="C:\\Lab\\bin\\a.exe"), win("process_start", "b", 0.2,
                                                                              binary="C:\\Lab\\bin\\b.exe"))
    first, second = pipe.builder.incident_ids()
    assert first.endswith("-0123456789abcdef") and second.endswith("-fedcba9876543210")
    assert pipe.builder.stats().ids_redrawn == 1


def test_default_ids_follow_the_contract_pattern(shipped):
    engine = RuleEngine(shipped, endpoint_id=LIN)
    builder = IncidentBuilder(engine, os="linux")
    graph = ProcessGraph()
    for event in fixture_events("NX-LIN-001"):
        graph.apply(event)
        builder.process(graph, event, engine.evaluate(graph, event))
    (incident_id,) = builder.incident_ids()
    assert re.fullmatch(r"linux-vm-01:INC-20261115T103006-[0-9a-f]{16}", incident_id)     # 64 random bits


# ================================================================== publishing: frozen versions
def opened(shipped, **kw: Any) -> Pipe:
    pipe = Pipe(shipped, **kw)
    pipe.feed(*fixture_events("NX-LIN-001"))
    return pipe


FIXTURE_MATCH = 1806.0          # NX-LIN-001 fixture: the match at 10:30:06.000Z is 1806 s after NOW


def advance(pipe: Pipe, seconds: float) -> None:
    """Advance the watermark with an unrelated event ``seconds`` after the fixture's match."""
    pipe.feed(lin("process_start", f"tick{next(_ids)}", FIXTURE_MATCH + seconds, binary=CAT))


def test_repeated_flush_returns_the_identical_frozen_version(shipped):
    pipe = opened(shipped)
    (first,) = pipe.builder.flush()
    (again,) = pipe.builder.flush()
    assert again is first and again.document == first.document
    assert (first.version, first.status) == (1, "open") and isinstance(first.document, bytes)
    with pytest.raises(dataclasses.FrozenInstanceError):
        first.document = b"{}"                                             # type: ignore[misc]
    doc = first.to_dict()
    check(doc)
    assert first.to_incident().incident_version == 1
    assert first.fingerprint == hashlib.sha256(json.dumps(
        {k: v for k, v in doc.items() if k not in ("incident_version", "updated_at_utc")},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


def test_ack_makes_the_incident_clean_and_the_next_version_follows_it(shipped):
    pipe = opened(shipped)
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    assert pipe.builder.flush() == ()
    advance(pipe, 120 + 5)                                                  # window + grace
    (v2,) = pipe.builder.flush()
    assert (v2.version, v2.status) == (2, "closed")
    assert v2.to_dict()["updated_at_utc"] >= v1.to_dict()["updated_at_utc"]
    assert {k: v for k, v in v2.to_dict().items() if k not in ("status", "incident_version", "updated_at_utc")} == \
        {k: v for k, v in v1.to_dict().items() if k not in ("status", "incident_version", "updated_at_utc")}
    pipe.builder.ack(v2)
    assert pipe.builder.incident_ids() == () and pipe.builder.stats().incidents_released == 1


def test_a_change_while_pending_never_alters_the_pending_version(shipped):
    """The counterexample: v2 is frozen with content A, then B happens. v2 stays A; A+B becomes v3."""
    pipe = opened(shipped)
    (v1,) = pipe.builder.flush()
    advance(pipe, 130)                                                      # B: the incident becomes due to close
    (still,) = pipe.builder.flush()
    assert still is v1 and still.status == "open"
    pipe.builder.ack(v1)
    (v2,) = pipe.builder.flush()
    assert (v2.version, v2.status) == (2, "closed")
    assert v2.document != v1.document


def test_closing_while_pending_keeps_the_pending_version_and_the_state(shipped):
    pipe = opened(shipped)
    (v1,) = pipe.builder.flush()
    advance(pipe, 500)
    assert pipe.builder.flush() == (v1,)
    assert pipe.builder.incident_ids() == (v1.incident_id,)
    pipe.builder.ack(v1)                                                     # an open version: not released
    assert pipe.builder.incident_ids() == (v1.incident_id,)
    (v2,) = pipe.builder.flush()
    pipe.builder.ack(v2)
    assert pipe.builder.incident_ids() == ()


def test_invalid_acknowledgements_change_nothing(shipped):
    pipe = opened(shipped)
    (v1,) = pipe.builder.flush()
    forged = [dataclasses.replace(v1, document=v1.document + b" "), dataclasses.replace(v1, version=2),
              dataclasses.replace(v1, fingerprint="0" * 64), dataclasses.replace(v1, status="closed"),
              dataclasses.replace(v1, incident_id=f"{LIN}:INC-OTHER")]
    for bad in forged:
        with pytest.raises(IncidentBuilderError):
            pipe.builder.ack(bad)
    with pytest.raises(TypeError):
        pipe.builder.ack(v1.to_dict())                                      # type: ignore[arg-type]
    assert pipe.builder.flush() == (v1,) and pipe.builder.stats().acks_rejected == len(forged)
    assert pipe.builder.stats().versions_acked == 0
    pipe.builder.ack(v1)
    pipe.builder.ack(v1)                                                     # duplicate: a no-op
    assert pipe.builder.stats().acks_duplicate == 1 and pipe.builder.stats().versions_acked == 1
    with pytest.raises(IncidentBuilderError):
        pipe.builder.ack(dataclasses.replace(v1, version=2))                 # nothing is pending
    advance(pipe, 200)
    (v2,) = pipe.builder.flush()
    with pytest.raises(IncidentBuilderError):
        pipe.builder.ack(dataclasses.replace(v2, version=1))                 # an old number with new bytes
    pipe.builder.ack(v2)
    with pytest.raises(IncidentBuilderError, match="released"):
        pipe.builder.ack(v2)


class FlakyStore:
    """A test double for A5: one document per (id, version) forever; can fail before or after writing."""

    def __init__(self) -> None:
        self.rows: dict[tuple[str, int], bytes] = {}
        self.fail: list[str] = []            # "before" or "after", consumed one per commit

    def commit(self, pending: PendingVersion) -> None:
        mode = self.fail.pop(0) if self.fail else None
        if mode == "before":
            raise OSError("disk full")
        key = (pending.incident_id, pending.version)
        if key in self.rows and self.rows[key] != pending.document:
            raise AssertionError(f"two different documents for {key}")
        self.rows[key] = pending.document
        if mode == "after":
            raise OSError("written, then the connection dropped")


def test_ambiguous_persistence_failure_is_retried_with_the_same_bytes(shipped):
    pipe = opened(shipped)
    store = FlakyStore()
    store.fail = ["after", "before"]
    (v1,) = pipe.builder.flush()
    for _ in range(2):
        with pytest.raises(OSError):
            store.commit(v1)
        assert pipe.builder.flush() == (v1,)                                 # no ack: retried unchanged
    store.commit(v1)
    pipe.builder.ack(v1)
    assert store.rows == {(v1.incident_id, 1): v1.document}


def test_randomized_schedules_never_publish_two_documents_under_one_version(shipped):
    for seed in range(40):
        rng = random.Random(seed)
        pipe = Pipe(shipped, WIN, limits=IncidentLimits(max_incidents=8, close_grace_seconds=1), strict=False)
        store = FlakyStore()
        t = 0.0
        for _ in range(120):
            action = rng.random()
            if action < 0.35:
                t += rng.choice([0.5, 5, 30, 70])
                name = f"p{next(_ids)}"
                binary = "C:\\Lab\\bin\\x.exe" if rng.random() < 0.6 else CMD
                pipe.feed(win("process_start", name, t, binary=binary))
            else:
                for pending in pipe.builder.flush():
                    store.fail = [rng.choice(["before", "after", None, None])]
                    try:
                        store.commit(pending)
                    except OSError:
                        continue
                    pipe.builder.ack(pending)
        t += 1000
        pipe.feed(win("process_start", "end", t, binary=CMD))
        for _ in range(4):
            for pending in pipe.builder.flush():
                store.fail = []
                store.commit(pending)
                pipe.builder.ack(pending)
        assert pipe.builder.incident_ids() == ()
        versions: dict[str, list[int]] = {}
        for (incident_id, version), document in store.rows.items():
            versions.setdefault(incident_id, []).append(version)
            check(json.loads(document))
        for incident_id, numbers in versions.items():
            assert sorted(numbers) == list(range(1, len(numbers) + 1)), (seed, incident_id)
            last = json.loads(store.rows[(incident_id, max(numbers))])
            assert last["status"] == "closed"
        stats = pipe.builder.stats()
        assert stats.incidents_created == stats.incidents_released == len(versions)


# ================================================================== exceptions, time and determinism
def test_a_failed_build_in_process_leaves_the_builder_unchanged(shipped, monkeypatch):
    pipe = Pipe(shipped)
    events = fixture_events("NX-LIN-001")
    pipe.feed(*events[:-1])
    pipe.graph.apply(events[-1])
    result = pipe.engine.evaluate(pipe.graph, events[-1])
    monkeypatch.setattr(incident_module, "validate_against_schema", lambda name, doc: ["boom"])
    with pytest.raises(IncidentBuilderError, match="boom"):
        pipe.builder.process(pipe.graph, events[-1], result)
    assert pipe.builder.incident_ids() == () and pipe.builder.stats() == BuilderStats()
    assert pipe.builder._newest == datetime(2026, 11, 15, 10, 30, 5, 900000, tzinfo=timezone.utc)
    monkeypatch.undo()
    pipe.builder.process(pipe.graph, events[-1], result)
    assert len(pipe.builder.incident_ids()) == 1


def test_a_model_violation_raises_the_builder_error_with_its_cause_and_changes_nothing(shipped, monkeypatch):
    """Review L1: a body the Pydantic model rejects (here an impossible local_response status) used to escape as a
    raw ValidationError."""
    pipe = Pipe(shipped)
    events = fixture_events("NX-LIN-001")
    pipe.feed(*events[:-1])
    pipe.graph.apply(events[-1])
    result = pipe.engine.evaluate(pipe.graph, events[-1])
    monkeypatch.setattr(IncidentBuilder, "_local_response",
                        staticmethod(lambda match: {"action": "none", "status": "pending"}))
    before = (pipe.builder.stats(), pipe.builder._newest)
    with pytest.raises(IncidentBuilderError, match="Incident model") as raised:
        pipe.builder.process(pipe.graph, events[-1], result)
    assert isinstance(raised.value.__cause__, ValidationError)
    assert pipe.builder.incident_ids() == () and (pipe.builder.stats(), pipe.builder._newest) == before


def test_a_model_violation_at_flush_is_a_counted_build_error(shipped):
    pipe = opened(shipped)
    (incident_id,) = pipe.builder.incident_ids()
    state = pipe.builder._incidents[incident_id]
    state.body = {**state.body, "severity": "catastrophic"}                 # white box: a corrupted body
    with pytest.raises(IncidentBuilderError, match="could not be frozen"):
        pipe.builder.flush()
    assert pipe.builder.stats().build_errors == 1 and pipe.builder.state_sizes()["pending_versions"] == 0


def test_a_strict_flush_failure_chains_the_first_error_and_isolates_it(shipped):
    pipe = Pipe(shipped, WIN)
    pipe.feed(win("process_start", "bad", 0, binary="C:\\Lab\\bin\\a.exe"),
              win("process_start", "good", 1, binary="C:\\Lab\\bin\\b.exe"))
    bad_id, good_id = pipe.builder.incident_ids()
    state = pipe.builder._incidents[bad_id]
    healthy_body = state.body
    state.body = {**healthy_body, "severity": "catastrophic"}               # white box: a corrupted body
    seen = []
    for attempt in (1, 2):
        with pytest.raises(IncidentFlushError, match="could not be frozen") as raised:
            pipe.builder.flush()
        cause = raised.value.__cause__
        assert isinstance(cause, IncidentBuilderError) and "Incident model" in str(cause)
        assert isinstance(cause.__cause__, ValidationError)
        assert raised.value.failed == (bad_id,) and pipe.builder.stats().build_errors == attempt
        (healthy,) = raised.value.pending                                   # the healthy version is reachable
        assert healthy.incident_id == good_id
        seen.append(healthy)
    assert seen[0] is seen[1] and seen[0].document == seen[1].document     # byte-identical on every attempt
    assert pipe.builder.stats().versions_frozen == 1
    state.body = healthy_body
    first, second = pipe.builder.flush()
    assert second is seen[0] and (first.incident_id, first.version) == (bad_id, 1)


def test_healthy_versions_from_a_partial_flush_failure_can_be_acknowledged(shipped):
    store = FlakyStore()
    pipe = Pipe(shipped, WIN, limits=IncidentLimits(close_grace_seconds=0))
    pipe.feed(win("process_start", "bad", 0, binary="C:\\Lab\\bin\\a.exe"),
              win("process_start", "good", 1, binary="C:\\Lab\\bin\\b.exe"))
    bad_id, good_id = pipe.builder.incident_ids()
    state = pipe.builder._incidents[bad_id]
    healthy_body = state.body
    state.body = {**healthy_body, "severity": "catastrophic"}
    for _ in range(3):                                                      # the caller A5/A8 must implement
        try:
            available = pipe.builder.flush()
        except IncidentFlushError as error:
            available = error.pending
        for pending in available:
            store.commit(pending)
            pipe.builder.ack(pending)
        pipe.feed(win("process_start", f"tick{next(_ids)}", 100, binary=CMD))
    assert [k for k in store.rows] == [(good_id, 1), (good_id, 2)]          # the healthy one published and closed
    assert pipe.builder.incident_ids() == (bad_id,)                         # released; the failing one retained
    lenient = Pipe(shipped, WIN, strict=False)
    lenient.feed(win("process_start", "bad", 0, binary="C:\\Lab\\bin\\a.exe"),
                 win("process_start", "good", 1, binary="C:\\Lab\\bin\\b.exe"))
    lenient_bad = lenient.builder.incident_ids()[0]
    lenient.builder._incidents[lenient_bad].body = {**healthy_body, "severity": "catastrophic"}
    (only,) = lenient.builder.flush()
    assert only.incident_id != lenient_bad and lenient.builder.stats().build_errors == 1


# ---------------------------------------------------------------- serialization-safe admission
SURROGATE = "\udcff"                                         # a lone surrogate: valid Python str, not valid Unicode text


def snapshot(*events: HostEvent) -> list[dict[str, Any]]:
    return [e.model_dump(mode="python") for e in events]


def lab_start(name: str, t: float = 0, **fields: Any) -> HostEvent:
    return win("process_start", name, t, binary=fields.pop("binary", "C:\\Lab\\bin\\x.exe"), **fields)


def refused(pipe: Pipe, event: HostEvent, kind: str = "_Unserializable") -> IncidentBuilderError:
    """Apply and evaluate ``event``, then check that ``process()`` refuses it without changing anything."""
    pipe.graph.apply(event)
    result = pipe.engine.evaluate(pipe.graph, event)
    assert result.matches
    before = (pipe.builder.incident_ids(), pipe.builder.stats(), pipe.builder._newest, snapshot(event),
              len(pipe.graph), len(pipe.graph.events))
    message = "cannot be published faithfully" if kind == "_Unserializable" else "cannot be represented"
    with pytest.raises(IncidentBuilderError, match=message) as raised:
        pipe.builder.process(pipe.graph, event, result)
    after = (pipe.builder.incident_ids(), pipe.builder.stats(), pipe.builder._newest, snapshot(event),
             len(pipe.graph), len(pipe.graph.events))
    assert after == before                                                  # builder, event and graph untouched
    assert type(raised.value.__cause__).__name__ == kind
    return raised.value


def test_a_lone_surrogate_in_a_matched_command_line_is_refused_atomically(shipped):
    """The publishing-halt counterexample: it used to be admitted, then failed at every flush."""
    pipe = Pipe(shipped, WIN)
    error = refused(pipe, lab_start("x", command_line="x.exe " + SURROGATE))
    assert isinstance(error.__cause__.__cause__, UnicodeEncodeError)
    pipe.feed(lab_start("y", 1))
    (only,) = pipe.builder.flush()                                          # publishing carries on
    check(only.to_dict())


def test_a_refused_match_takes_no_capacity_and_healthy_matches_continue(shipped, caplog):
    pipe = Pipe(shipped, WIN, strict=False, limits=IncidentLimits(max_incidents=1))
    with caplog.at_level("ERROR", logger="nexus_endpoint_core.incident"):
        pipe.feed(lab_start("x", command_line="x.exe " + SURROGATE))
    assert pipe.builder.incident_ids() == () and pipe.builder.stats().matches_unserializable == 1
    assert any("rejected and not published" in r.getMessage() for r in caplog.records)
    pipe.feed(lab_start("y", 1))                                            # the only slot is still free
    assert len(pipe.builder.incident_ids()) == 1 and pipe.builder.stats().matches_dropped_capacity == 0


def test_a_lone_surrogate_in_contextual_evidence_refuses_the_incident(shipped):
    """Not a bound event: a file the lab binary wrote before connecting out (NX-LIN-003 context)."""
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN),
              lin("file_access", "bin", 0.5, binary=LAB_BIN, file={"path": "/tmp/" + SURROGATE, "operation": "write"}))
    refused(pipe, lin("network_connect", "bin", 1, binary=LAB_BIN))


@pytest.mark.parametrize("attributes", [{"k": {"nested": SURROGATE}}, {"k": ["ok", SURROGATE]},
                                        {"k": {SURROGATE: 1}}, {SURROGATE: "v"}],
                         ids=["nested value", "list item", "nested key", "top-level key"])
def test_invalid_unicode_in_attributes_refuses_the_incident(shipped, attributes):
    refused(Pipe(shipped, WIN), lab_start("x", attributes={"sensor": "sysmon", **attributes}))


@pytest.mark.parametrize("field", ["event_id", "process_instance_id", "binary", "user", "parent_process_instance_id"])
def test_invalid_unicode_in_identity_or_reference_fields_refuses_the_incident(shipped, field):
    values = {"event_id": f"{WIN}:evt-{SURROGATE}", "process_instance_id": f"{WIN}:x{SURROGATE}",
              "binary": f"C:\\Lab\\bin\\x{SURROGATE}.exe", "user": f"lab{SURROGATE}",
              "parent_process_instance_id": f"{WIN}:p{SURROGATE}"}
    # host_event.schema.json gives event ids a pattern that the HostEvent model does not enforce: a contract violation
    kind = "_Unrepresentable" if field == "event_id" else "_Unserializable"
    refused(Pipe(shipped, WIN), lab_start("x", **{field: values[field]}), kind)


def test_a_schema_invalid_evidence_event_is_a_counted_rejection_in_lenient_mode(shipped):
    pipe = Pipe(shipped, WIN, strict=False)
    pipe.feed(lab_start("x", event_id=f"{WIN}:not-an-event-id"))           # the HostEvent model accepts it
    assert pipe.builder.incident_ids() == () and pipe.builder.stats().matches_unrepresentable == 1
    pipe.feed(lab_start("y", 1))
    assert len(pipe.builder.incident_ids()) == 1


def test_invalid_unicode_in_a_connection_event_id_is_a_rejection_not_a_crash(shipped):
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN))
    error = refused(pipe, lin("network_connect", "bin", 1, binary=LAB_BIN, event_id=f"{LIN}:evt-{SURROGATE}"))
    assert "not valid Unicode text" in str(error.__cause__)


@pytest.mark.parametrize("value", [float("nan"), float("inf"), {"a"}, (1, 2), b"ab", b"\xff", {1: "one"}],
                         ids=["nan", "infinity", "set", "tuple", "bytes", "invalid bytes", "int key"])
def test_values_json_cannot_represent_exactly_are_refused_not_rewritten(shipped, value):
    """The JSON dump would silently publish null, a list, a string or a string key instead."""
    refused(Pipe(shipped, WIN), lab_start("x", attributes={"x": value}))


def test_valid_non_ascii_text_is_published_unchanged(shipped):
    arabic, astral = "تشغيل الملف", "😀 𝒳 \U0010fffd"
    pipe = Pipe(shipped)
    start = lin("process_start", "bin", 0, binary=LAB_BIN, command_line=f"{LAB_BIN} --name {arabic} {astral}",
                user="مستخدم", attributes={"sensor": "tetragon", "note": astral, arabic: [astral]})
    write = lin("file_access", "bin", 0.5, binary=LAB_BIN, file={"path": f"/tmp/{arabic}/{astral}", "operation": "write"})
    net = lin("network_connect", "bin", 1, binary=LAB_BIN)
    pipe.feed(start, write, net)
    (pending,) = pipe.builder.flush()
    doc = pending.to_dict()
    check(doc)
    published = {item["event_id"]: item["event"] for item in doc["evidence"]}
    for event in (start, write, net):
        assert published[event.event_id] == event.model_dump(mode="python", exclude_none=True)
    assert arabic.encode("utf-8") in pending.document and astral.encode("utf-8") in pending.document   # not escaped
    assert doc["process_nodes"][0]["command_line"] == start.command_line
    assert any(r["to"] == f"file:/tmp/{arabic}/{astral}" for r in doc["relationships"])


def test_lenient_mode_keeps_the_healthy_match_of_a_mixed_result(shipped):
    pipe = Pipe(shipped, strict=False)
    net, result = two_match_result(pipe)
    good, bad = result.matches
    tainted = bad.events["read"].model_copy(update={"attributes": {"x": SURROGATE}})
    bad = dataclasses.replace(bad, events={**bad.events, "read": tainted})
    pipe.builder.process(pipe.graph, net, EngineResult(matches=(bad, good)))
    assert len(pipe.builder.incident_ids()) == 1 and pipe.builder.stats().matches_unserializable == 1
    (pending,) = pipe.builder.flush()
    assert pending.to_dict()["rule_matches"][0]["bindings"] == dict(good.bindings)
    strict = Pipe(shipped)
    net, result = two_match_result(strict)
    good, bad = result.matches
    bad = dataclasses.replace(bad, events={**bad.events, "read": bad.events["read"].model_copy(
        update={"attributes": {"x": SURROGATE}})})
    with pytest.raises(IncidentBuilderError, match="cannot be published faithfully"):
        strict.builder.process(strict.graph, net, EngineResult(matches=(good, bad)))
    assert strict.builder.incident_ids() == ()


def test_admitted_state_is_not_aliased_to_the_source_event_or_graph(shipped):
    pipe = Pipe(shipped)
    start = lin("process_start", "bin", 0, binary=LAB_BIN, attributes={"sensor": "tetragon", "tags": ["a"]})
    pipe.feed(start, lin("network_connect", "bin", 1, binary=LAB_BIN))
    expected = start.model_dump(mode="python", exclude_none=True)
    start.attributes["tags"].append("changed later")                       # an adapter reusing its objects
    start.attributes["new"] = 1
    pipe.graph.get(f"{LIN}:bin").command_line = "rewritten"
    (pending,) = pipe.builder.flush()
    doc = pending.to_dict()
    assert next(i["event"] for i in doc["evidence"] if i["event_id"] == start.event_id) == expected
    assert doc["process_nodes"][0].get("command_line") != "rewritten"


def test_a_preparation_time_model_violation_raises_the_builder_error_with_its_cause(shipped):
    """A contract sub-model rejects graph data while the incident is being prepared (white box: a corrupted node)."""
    pipe = Pipe(shipped)
    events = fixture_events("NX-LIN-001")
    pipe.feed(*events[:-1])
    pipe.graph.apply(events[-1])
    result = pipe.engine.evaluate(pipe.graph, events[-1])
    pipe.graph.get(f"{LIN}:exec-bash01").command_line = 123                 # type: ignore[assignment]
    before = (pipe.builder.stats(), pipe.builder._newest)
    with pytest.raises(IncidentBuilderError, match="NX-LIN-001 violates the contract models") as raised:
        pipe.builder.process(pipe.graph, events[-1], result)
    assert isinstance(raised.value.__cause__, ValidationError)
    assert pipe.builder.incident_ids() == () and (pipe.builder.stats(), pipe.builder._newest) == before


@pytest.mark.parametrize("live", [False, True], ids=["event-time", "idle-clock"])
def test_an_incident_already_due_at_its_first_flush_is_a_closed_version_1(shipped, live):
    now = [datetime(2026, 11, 15, 10, 30, 6, tzinfo=timezone.utc)]
    pipe = opened(shipped, **({"clock": lambda: now[0]} if live else {}))
    if live:
        now[0] += timedelta(seconds=600)                                    # quiet host: only the clock moved
    else:
        advance(pipe, 600)                                                  # replay: a much later event
    (only,) = pipe.builder.flush()
    assert (only.version, only.status) == (1, "closed")
    check(only.to_dict())
    assert pipe.builder.flush() == (only,)
    pipe.builder.ack(only)
    assert pipe.builder.incident_ids() == () and pipe.builder.flush() == ()
    assert pipe.builder.stats().versions_frozen == 1 and pipe.builder.stats().incidents_released == 1


def test_process_can_be_retried_with_the_held_result_but_the_engine_will_not_report_it_again(shipped):
    """The integration boundary: builder atomicity is not pipeline atomicity."""
    pipe = Pipe(shipped, WIN, limits=IncidentLimits(max_incidents=1, close_grace_seconds=0))
    pipe.feed(win("process_start", "a", 0, binary="C:\\Lab\\bin\\a.exe"),
              win("process_start", "tick", 61, binary=CMD))
    (closed,) = pipe.builder.flush()                                        # due, waiting for its acknowledgement
    assert closed.status == "closed"
    event = win("process_start", "b", 100, binary="C:\\Lab\\bin\\b.exe")
    pipe.graph.apply(event)
    result = pipe.engine.evaluate(pipe.graph, event)
    with pytest.raises(IncidentBuilderError, match="max_incidents=1"):
        pipe.builder.process(pipe.graph, event, result)
    again = pipe.engine.evaluate(pipe.graph, event)
    assert again.disposition == "duplicate" and again.matches == ()         # the engine will not report it again
    pipe.builder.ack(closed)                                                # removes the cause
    pipe.builder.process(pipe.graph, event, result)                         # the held result still works
    assert len(pipe.builder.incident_ids()) == 1 and pipe.builder.stats().incidents_created == 2


def unordered_lab_rule(tmp_path):
    """NX-LIN-003 without order or lineage: the connecting process need not descend from the root."""
    data = yaml.safe_load((RULES / "NX-LIN-003.yaml").read_text(encoding="utf-8"))
    data["ordered"] = False
    del data["steps"][1]["lineage"]
    data.pop("response")
    path = tmp_path / "NX-LIN-003.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_rule(path)


@pytest.mark.parametrize("parent", [None, "gone"])
def test_parent_gaps_of_a_bound_process_that_is_not_the_root(tmp_path, parent):
    """The connecting process is bound but has no observed parent: no parent id at all, or one naming a process the
    graph only knows as a placeholder. Either is on the matched path, so confidence is medium."""
    pipe = Pipe([unordered_lab_rule(tmp_path)])
    pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN),
              lin("network_connect", "other", 1, parent=parent, binary=CURL))
    doc = pipe.only_document()
    check(doc)
    assert doc["root_process_instance_id"] == f"{LIN}:bin"
    assert {n["process_instance_id"]: n["role"] for n in doc["process_nodes"]} == {
        f"{LIN}:bin": "root", f"{LIN}:other": "matched"}
    gap = next(g for g in doc["gaps"] if g["code"] == "PARENT_NOT_OBSERVED" and f"{LIN}:other" in g["related"])
    if parent is None:
        assert gap == {"code": "PARENT_NOT_OBSERVED", "message": f"the parent of {LIN}:other was not observed",
                       "related": [f"{LIN}:other"]}
    else:
        assert gap["related"] == [f"{LIN}:gone", f"{LIN}:other"] and "placeholder" in gap["message"]
    assert doc["confidence"] == "medium"
    assert not [r for r in doc["relationships"] if r["type"] == "PARENT_OF"]


def test_missing_parent_of_a_bound_process_that_is_not_the_root(tmp_path):
    graph = ProcessGraph(max_nodes=3, auto_gc_interval=0)
    pipe = Pipe([unordered_lab_rule(tmp_path)], graph=graph)
    pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN), lin("process_start", "p", 0.1, binary=BASH),
              lin("process_start", "other", 0.2, parent="p", binary=CURL), lin("process_exit", "p", 0.3, binary=BASH),
              lin("process_start", "filler", 0.4, binary=CAT))
    graph.gc()
    assert graph.get(f"{LIN}:p") is None and graph.get(f"{LIN}:other") is not None
    pipe.feed(lin("network_connect", "other", 1, parent="p", binary=CURL))
    doc = pipe.only_document()
    check(doc)
    gap = next(g for g in doc["gaps"] if g["code"] == "PARENT_NOT_OBSERVED" and f"{LIN}:other" in g["related"])
    assert gap["related"] == [f"{LIN}:p", f"{LIN}:other"] and "not in the process graph" in gap["message"]
    assert doc["confidence"] == "medium"


def test_a_failed_freeze_is_counted_and_retried(shipped, monkeypatch):
    pipe = opened(shipped)
    real = incident_module.validate_against_schema
    monkeypatch.setattr(incident_module, "validate_against_schema", lambda name, doc: ["boom"])
    with pytest.raises(IncidentBuilderError, match="could not be frozen"):
        pipe.builder.flush()
    assert pipe.builder.state_sizes()["pending_versions"] == 0 and pipe.builder.stats().build_errors == 1
    monkeypatch.setattr(incident_module, "validate_against_schema", real)
    (v1,) = pipe.builder.flush()
    assert v1.version == 1

    lenient = opened(shipped, strict=False)
    monkeypatch.setattr(incident_module, "validate_against_schema", lambda name, doc: ["boom"])
    assert lenient.builder.flush() == ()
    assert lenient.builder.stats().build_errors == 1


def test_live_clock_caps_a_future_dated_watermark(shipped):
    """close_at = 10:32:06, grace 5 s. A future-dated event cannot close the incident before the clock gets there."""
    now = [datetime(2026, 11, 15, 10, 30, 6, tzinfo=timezone.utc)]
    pipe = opened(shipped, clock=lambda: now[0])
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    advance(pipe, 3600)
    assert pipe.builder.flush() == ()
    now[0] = datetime(2026, 11, 15, 10, 32, 10, 999000, tzinfo=timezone.utc)
    assert pipe.builder.flush() == ()
    now[0] += timedelta(milliseconds=1)
    assert pipe.builder.flush()[0].status == "closed"


def test_live_idle_fallback_closes_on_a_quiet_host(shipped):
    """No event after the match: the watermark stays at 10:30:06, so only the clock (close_at + 60 s) closes it."""
    now = [datetime(2026, 11, 15, 10, 30, 6, tzinfo=timezone.utc)]
    pipe = opened(shipped, clock=lambda: now[0])
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    now[0] = datetime(2026, 11, 15, 10, 33, 5, 999000, tzinfo=timezone.utc)
    assert pipe.builder.flush() == ()
    now[0] += timedelta(milliseconds=1)
    (v2,) = pipe.builder.flush()
    assert v2.status == "closed" and v2.to_dict()["updated_at_utc"] == "2026-11-15T10:30:06.000Z"


def test_closing_decided_while_pending_survives_a_clock_step_back(shipped):
    """The incident becomes due while v1 is pending; then the live clock steps back. v2 is still the closed version."""
    now = [datetime(2026, 11, 15, 10, 30, 6, tzinfo=timezone.utc)]
    pipe = opened(shipped, clock=lambda: now[0])
    (v1,) = pipe.builder.flush()
    now[0] = datetime(2026, 11, 15, 10, 40, 0, tzinfo=timezone.utc)
    assert pipe.builder.flush() == (v1,)                                     # due now, but v1 is frozen
    now[0] = datetime(2026, 11, 15, 10, 30, 7, tzinfo=timezone.utc)          # NTP step back
    pipe.builder.ack(v1)
    (v2,) = pipe.builder.flush()
    assert (v2.version, v2.status) == (2, "closed")


def test_unchanged_content_is_never_republished(shipped):
    """White box: A4b will mark incidents dirty without always changing them (a repeat already present). Then no
    version may be frozen."""
    pipe = opened(shipped)
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    pipe.builder._incidents[v1.incident_id].dirty = True
    assert pipe.builder.flush() == () and pipe.builder.stats().versions_frozen == 1


def test_replay_closes_on_event_time_only(shipped):
    pipe = opened(shipped)
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    advance(pipe, 124.999)
    assert pipe.builder.flush() == ()
    advance(pipe, 125)
    assert pipe.builder.flush()[0].status == "closed"


def test_identical_input_gives_identical_bytes(shipped):
    documents = []
    for _ in range(2):
        pipe = Pipe(shipped)
        pipe.feed(lin("process_start", "login", -1, binary="/usr/lib/systemd/systemd"))
        pipe.feed(*fixture_events("NX-LIN-001"))
        documents.append([p.document for p in pipe.builder.flush()])
    assert documents[0] == documents[1] and len(documents[0]) == 1


def test_the_builder_is_not_exported_by_the_package():
    import nexus_endpoint_core
    assert not hasattr(nexus_endpoint_core, "IncidentBuilder")
    assert "A4a" in incident_module.__doc__ and "do not wire it into a live agent" in incident_module.__doc__


# ================================================================== ancestry and relationship evidence corrections
SYSTEMD = "/usr/lib/systemd/systemd"
SEEDED = {"identity_resolution": "placeholder", "placeholder": True}


def parent_gaps(doc: dict[str, Any], *related: str) -> list[dict[str, Any]]:
    """PARENT_NOT_OBSERVED gaps whose related ids are exactly ``related`` (short process names)."""
    wanted = [f"{doc['endpoint_id']}:{name}" for name in related]
    return [g for g in doc["gaps"] if g["code"] == "PARENT_NOT_OBSERVED" and g["related"] == wanted]


def parent_edges(doc: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    prefix = len(doc["endpoint_id"]) + 1
    return {(r["from"][prefix:], r["to"][prefix:]): r for r in doc["relationships"] if r["type"] == "PARENT_OF"}


@pytest.mark.parametrize("ppid, said", [(None, "none"), (4321, "4321"), (0, "0")])
def test_root_without_a_parent_identity_or_reason_is_a_gap(shipped, ppid, said):
    """No parent id and no sensor reason: the ancestry is unknown, whatever the parent PID says. The gap claims neither
    that a parent existed nor that there is none; parent PID 0 in particular proves neither."""
    pipe = Pipe(shipped)
    extra = {} if ppid is None else {"ppid": ppid}
    pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN, **extra),
              lin("network_connect", "bin", 1, binary=LAB_BIN, **extra))
    doc = pipe.only_document()
    check(doc)
    (gap,) = doc["gaps"]
    assert gap["code"] == "PARENT_NOT_OBSERVED" and gap["related"] == [f"{LIN}:bin"]
    assert gap["message"] == (
        f"the ancestry of the root {LIN}:bin is unknown: the process graph links no parent identity to it (reported "
        f"parent PID: {said}), which does not show whether it has a parent")
    assert doc["confidence"] == "high"          # unchanged policy: the root's own parent is outside the matched path


def test_a_placeholder_root_without_a_parent_identity_is_a_gap(shipped):
    pipe = Pipe(shipped, strict=False)
    pipe.feed(*(lin("network_connect", "scan", 1 + 0.1 * i, binary=PY, network={"dst_port": 1000 + i})
                for i in range(15)))
    doc = pipe.only_document()
    check(doc)
    assert doc["process_nodes"][0]["placeholder"] is True
    assert len(parent_gaps(doc, "scan")) == 1


def test_a_root_whose_parent_is_observed_has_no_parent_gap(shipped):
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "login", 0, binary=SYSTEMD), *lab_run(1))
    doc = pipe.only_document()
    check(doc)
    assert doc["root_process_instance_id"] == f"{LIN}:bin"
    assert doc["gaps"] == []


def test_ancestry_resolved_by_a_later_event_leaves_no_gap_for_that_process(shipped):
    """bin's start names no parent; its later connection does. The gap belongs to the new root, which has none."""
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "login", 0, binary=BASH), lin("process_start", "bin", 1, binary=LAB_BIN),
              lin("network_connect", "bin", 2, parent="login", binary=LAB_BIN))
    doc = pipe.only_document()
    check(doc)
    assert doc["root_process_instance_id"] == f"{LIN}:login"
    assert parent_gaps(doc, "bin") == [] and len(parent_gaps(doc, "login")) == 1


def l1_through(mid: HostEvent) -> list[HostEvent]:
    """L1 with one process between the interpreter and the shell: py -> mid -> bash."""
    events = l1()
    events[1] = lin("process_start", "bash", 1, parent="mid", binary=BASH)
    return [events[0], mid, *events[1:]]


def mid_start(**attributes: Any) -> HostEvent:
    return lin("process_start", "mid", 0.5, parent="py", binary="/usr/bin/make", attributes=attributes)


@pytest.mark.parametrize("attributes", [SEEDED, {"identity_resolution": "placeholder"}, {"placeholder": True}])
def test_a_link_from_a_seeded_placeholder_parent_is_inferred_and_keeps_its_evidence(shipped, attributes):
    events = l1_through(mid_start(**attributes))
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    edge = parent_edges(doc)[("mid", "bash")]
    assert edge["basis"] == "inferred" and "the parent is a placeholder: its start was not observed" in edge["note"]
    assert edge["evidence_event_ids"] == [events[2].event_id]          # bash's own start, which names the parent
    assert len(parent_gaps(doc, "mid", "bash")) == 1
    assert ("IDENTITY_INFERRED", [f"{LIN}:mid"]) in [(g["code"], g["related"]) for g in doc["gaps"]]
    # py -> mid has no evidence (seeded start only), so the shell's required descent from the interpreter is unproven
    assert ("py", "mid") not in parent_edges(doc) and doc["confidence"] == "low"
    check(doc)


def test_a_link_from_an_observed_parent_stays_observed(shipped):
    pipe = Pipe(shipped)
    pipe.feed(*l1_through(mid_start()))
    doc = pipe.only_document()
    check(doc)
    assert {k: v["basis"] for k, v in parent_edges(doc).items()} == {
        ("py", "mid"): "observed", ("mid", "bash"): "observed", ("bash", "cat"): "observed",
        ("bash", "curl"): "observed"}


def test_a_link_known_only_from_a_seeded_start_is_omitted_with_a_gap(shipped):
    """mid's parent is named only by its seeded start, which is never evidence."""
    events = l1_through(mid_start(**SEEDED))
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    assert ("py", "mid") not in parent_edges(doc)
    assert events[1].event_id not in {e["event_id"] for e in doc["evidence"]}
    (gap,) = parent_gaps(doc, "py", "mid")
    assert "omitted" in gap["message"] and "no included event" in gap["message"]


def test_a_link_without_an_included_supporting_event_is_omitted_with_a_gap(shipped):
    """cat's start left the graph's cache and no other cat event names its parent: no link, and nothing borrowed."""
    graph = ProcessGraph(max_events=3)
    events = l1()
    events[3] = lin("file_access", "cat", 2.1, binary=CAT, file={"path": "/lab/protected/confidential.txt",
                                                                 "operation": "read"})
    pipe = Pipe(shipped, graph=graph)
    pipe.feed(*events)
    assert graph.events.get(events[2].event_id) is None
    doc = pipe.only_document()
    check(doc)
    assert ("bash", "cat") not in parent_edges(doc)
    (gap,) = parent_gaps(doc, "bash", "cat")
    assert "omitted" in gap["message"] and "no included event" in gap["message"]
    assert [r["type"] for r in doc["relationships"] if r["from"] == f"{LIN}:cat"] == ["ACCESSED_FILE"]
    node = next(n for n in doc["process_nodes"] if n["process_instance_id"] == f"{LIN}:cat")
    assert node["parent_process_instance_id"] == f"{LIN}:bash"          # the graph's claim is kept (see the README)
    assert doc["confidence"] == "low"           # the read step must descend from the shell: required lineage unproven


def test_a_link_named_only_by_a_non_start_event_is_inferred_with_a_gap(shipped):
    """cat's start left the cache, but its file event names the parent. docs/02 section 2 derives PARENT_OF from the
    child's process_start, so that event supports an inferred link only, and the missing start is a gap."""
    graph = ProcessGraph(max_events=3)
    events = l1()
    pipe = Pipe(shipped, graph=graph)
    pipe.feed(*events)
    assert graph.events.get(events[2].event_id) is None
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("bash", "cat")]
    assert edge["evidence_event_ids"] == [events[3].event_id] and edge["basis"] == "inferred"
    assert "process start is not included" in edge["note"]
    (gap,) = parent_gaps(doc, "bash", "cat")
    assert "process start of" in gap["message"] and "file_access" in gap["message"]
    assert doc["confidence"] == "medium"        # cat is bound


# ================================================================== confidence cap and relationship basis
def l1_with_helper(*helper: HostEvent) -> list[HostEvent]:
    """L1 plus events of 'helper', a child of curl outside the matched path (a context descendant)."""
    events = l1()
    return [*events[:5], *helper, events[5]]


@pytest.mark.parametrize("kind", ["fallback event", "placeholder process"])
def test_identity_doubt_anywhere_in_the_incident_caps_confidence_at_medium(shipped, kind):
    """docs/07 section 2.8 and docs/02 section 1: any placeholder or fallback identity in the incident means at most
    medium, also outside the matched path."""
    if kind == "fallback event":
        helper = [lin("process_start", "helper", 3.5, parent="curl", binary=CAT),
                  lin("file_access", "helper", 3.6, parent="curl", binary=CAT,
                      attributes={"identity_resolution": "pid_start_time"})]
    else:
        helper = [lin("file_access", "helper", 3.6, parent="curl", binary=CAT)]        # its start was never seen
    pipe = Pipe(shipped)
    pipe.feed(*l1_with_helper(*helper))
    doc = pipe.only_document()
    check(doc)
    nodes = {n["process_instance_id"]: n for n in doc["process_nodes"]}
    assert nodes[f"{LIN}:helper"]["role"] == "context"
    assert any(g["code"] == "IDENTITY_INFERRED" and f"{LIN}:helper" in g["related"] for g in doc["gaps"])
    assert doc["confidence"] == "medium"


def test_the_roots_own_unobserved_parent_still_leaves_confidence_high(shipped):
    """The root's parent is context, not part of the detection: a gap only (unchanged policy)."""
    pipe = Pipe(shipped)
    pipe.feed(*fixture_events("NX-LIN-001"))
    doc = pipe.only_document()
    assert gap_codes(doc) == ["PARENT_NOT_OBSERVED"] and doc["confidence"] == "high"


def test_a_link_to_a_placeholder_child_is_inferred(shipped):
    """scan's start was never seen: its events name the parent but carry no identity metadata. Missing metadata is not
    proof of a native identity when the graph never observed the process start."""
    pipe = Pipe(shipped, strict=False)
    pipe.feed(lin("process_start", "sh", 0, binary=BASH), *scan(1, 15))
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("sh", "scan")]
    assert edge["basis"] == "inferred" and "child is a placeholder" in edge["note"]
    assert len(parent_gaps(doc, "sh", "scan")) == 1
    activity = [r for r in doc["relationships"] if r["type"] == "CONNECTED_TO"]
    assert len(activity) == 15 and {(r["basis"], r["note"]) for r in activity} == {
        ("inferred", "the process is a placeholder: its start was not observed")}
    assert doc["confidence"] == "medium"


def test_a_parent_with_a_fallback_identity_gives_an_inferred_link(shipped):
    pipe = Pipe(shipped)
    events = l1_through(mid_start(identity_resolution="pid_start_time"))
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("mid", "bash")]
    assert edge["basis"] == "inferred" and "parent's identity was resolved by 'pid_start_time'" in edge["note"]
    assert edge["evidence_event_ids"] == [events[2].event_id]
    assert doc["confidence"] == "medium"


def test_absent_identity_metadata_on_an_observed_process_keeps_the_link_observed(shipped):
    """The shipped fixture's events mostly carry no identity_resolution; their processes were observed starting."""
    pipe = Pipe(shipped)
    pipe.feed(*fixture_events("NX-LIN-001"))
    doc = pipe.only_document()
    assert {r["basis"] for r in doc["relationships"]} == {"observed"}


def test_the_strongest_included_event_naming_the_parent_is_cited(shipped):
    """cat's start left the cache. An earlier fallback event and a later native event both name the parent: the native
    one is cited, and the link stays inferred because neither is the process start."""
    graph = ProcessGraph(max_events=4)
    events = l1()
    events[3] = lin("file_access", "cat", 2.1, parent="bash", binary=CAT, attributes={"identity_resolution": "pid_start_time"},
                    file={"path": "/lab/protected/confidential.txt", "operation": "read"})
    native = lin("file_access", "cat", 2.2, parent="bash", binary=CAT, file={"path": "/tmp/x", "operation": "write"})
    events.insert(4, native)
    pipe = Pipe(shipped, graph=graph)
    pipe.feed(*events)
    assert graph.events.get(events[2].event_id) is None
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("bash", "cat")]
    assert edge["evidence_event_ids"] == [native.event_id] and edge["basis"] == "inferred"
    assert "pid_start_time" not in edge["note"]


@pytest.mark.parametrize("conflict", ["parent id", "parent pid"])
def test_conflicting_parent_observations_are_not_hidden(shipped, conflict):
    """cat's start names bash; a later cat event names another parent, or a parent PID that is not bash's."""
    events = l1()
    if conflict == "parent id":
        events[3] = lin("file_access", "cat", 2.1, parent="other", binary=CAT,
                        file={"path": "/lab/protected/confidential.txt", "operation": "read"})
    else:
        events[3] = lin("file_access", "cat", 2.1, parent="bash", binary=CAT, ppid=9999,
                        file={"path": "/lab/protected/confidential.txt", "operation": "read"})
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("bash", "cat")]
    assert edge["basis"] == "inferred" and "disagree about its parent" in edge["note"]
    assert edge["evidence_event_ids"] == [events[2].event_id]          # the start still names bash
    assert any(g["code"] == "PARENT_NOT_OBSERVED" and "disagree" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "low"           # the read step must descend from the shell: the link is disputed


def cat_read(**extra: Any) -> HostEvent:
    return lin("file_access", "cat", 2.1, binary=CAT, file={"path": "/lab/protected/confidential.txt", "operation": "read"},
               **{"parent": "bash", **extra})


@pytest.mark.parametrize("ppid", [None, 0, -1])
def test_an_unknown_parent_pid_is_not_a_contradiction(shipped, ppid):
    """Parent PID 0 means unknown here (the graph's own marker, and no source establishes that it means no parent), a
    negative value is not a PID, and a missing one says nothing: none of them contradicts the parent id of the start."""
    events = l1()
    events[3] = cat_read() if ppid is None else cat_read(ppid=ppid)
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("bash", "cat")]
    assert edge["basis"] == "observed" and edge["evidence_event_ids"] == [events[2].event_id]
    assert not any("disagree" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "high"


def test_a_parent_pid_equal_to_the_parents_is_not_a_contradiction(shipped):
    events = l1()
    bash_pid = events[1].pid
    events[3] = cat_read(ppid=bash_pid)
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    assert parent_edges(doc)[("bash", "cat")]["basis"] == "observed"
    assert not any("disagree" in g["message"] for g in doc["gaps"])


@pytest.mark.parametrize("ppid", [None, 0, 9999])
def test_a_conflicting_parent_instance_is_a_contradiction_whatever_the_parent_pid(shipped, ppid):
    events = l1()
    events[3] = cat_read(parent="other") if ppid is None else cat_read(parent="other", ppid=ppid)
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("bash", "cat")]
    assert edge["basis"] == "inferred" and "disagree about its parent" in edge["note"]
    assert any(g["code"] == "PARENT_NOT_OBSERVED" and "disagree" in g["message"] for g in doc["gaps"])


def test_the_roots_own_unknown_ancestry_gap_is_unchanged_by_the_pid_rule(shipped):
    for ppid in (None, 0, 4321):
        extra = {} if ppid is None else {"ppid": ppid}
        pipe = Pipe(shipped)
        pipe.feed(lin("process_start", "bin", 0, binary=LAB_BIN, **extra), lin("network_connect", "bin", 1, binary=LAB_BIN, **extra))
        (gap,) = pipe.only_document()["gaps"]
        assert gap["code"] == "PARENT_NOT_OBSERVED" and "is unknown" in gap["message"]


# ================================================================== required rule lineage and low confidence
def test_a_required_lineage_link_without_evidence_is_low(shipped):
    """The read step must descend from the shell (docs: NX-LIN-001). cat's start left the cache and no other cat event
    names a parent, so the published relationships cannot establish bash -> cat."""
    graph = ProcessGraph(max_events=3)
    events = l1()
    events[3] = cat_read(parent=None)
    pipe = Pipe(shipped, graph=graph)
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    assert ("bash", "cat") not in parent_edges(doc)
    (gap,) = [g for g in doc["gaps"] if "required lineage" in g["message"]]
    assert gap["code"] == "PARENT_NOT_OBSERVED" and gap["related"] == [f"{LIN}:cat", f"{LIN}:bash"]
    assert "step read" in gap["message"] and "descendant_of shell" in gap["message"]
    assert doc["confidence"] == "low"


def test_a_required_lineage_through_a_seeded_parent_without_a_link_is_low(shipped):
    """shell must descend from interp within 2 generations: py -> mid -> bash. mid is known only from its seeded start,
    so py -> mid has no evidence, and the chain cannot be established although the engine followed the graph."""
    pipe = Pipe(shipped)
    pipe.feed(*l1_through(mid_start(**SEEDED)))
    doc = pipe.only_document()
    check(doc)
    assert ("py", "mid") not in parent_edges(doc) and parent_edges(doc)[("mid", "bash")]["basis"] == "inferred"
    (gap,) = [g for g in doc["gaps"] if "required lineage" in g["message"]]
    assert gap["related"] == [f"{LIN}:bash", f"{LIN}:py"] and "step shell" in gap["message"]
    assert doc["confidence"] == "low"


def test_a_contradicted_required_lineage_link_is_low(shipped):
    events = l1()
    events[3] = cat_read(parent="other")
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    assert parent_edges(doc)[("bash", "cat")]["basis"] == "inferred"
    assert any("required lineage" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "low"


def child_of_rule(tmp_path) -> Any:
    """NX-LIN-001 with the shell required to be a direct child of the interpreter (one generation)."""
    data = yaml.safe_load((RULES / "NX-LIN-001.yaml").read_text(encoding="utf-8"))
    data["steps"][1]["lineage"] = {"relation": "child_of", "of": "interp"}
    path = tmp_path / "NX-LIN-001.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_rule(path)


@pytest.mark.parametrize("contradicted", [False, True])
def test_a_child_of_lineage_needs_its_one_published_link(shipped, tmp_path, contradicted):
    events = l1()
    if contradicted:       # a later bash event names another parent: the py -> bash link is disputed
        events.insert(2, lin("dns_query", "bash", 1.5, parent="other", binary=BASH, dns={"query": "lab.local"}))
    pipe = Pipe([child_of_rule(tmp_path)])
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    assert doc["rule_matches"][0]["rule_id"] == "NX-LIN-001"
    assert (parent_edges(doc)[("py", "bash")]["basis"] == "inferred") == contradicted
    assert any("required lineage of step shell (child_of interp)" in g["message"] for g in doc["gaps"]) == contradicted
    assert doc["confidence"] == ("low" if contradicted else "high")


# ---- native contradictions versus disagreements of uncertain identity attribution
def evidence_is_exact(doc: dict[str, Any], events: list[HostEvent], *must_include: HostEvent) -> None:
    """Every published evidence event equals the observed HostEvent, and the disagreeing ones are not dropped."""
    source = {e.event_id: e.model_dump(mode="python", exclude_none=True) for e in events}
    assert all(item["event"] == source[item["event_id"]] for item in doc["evidence"])
    assert {e.event_id for e in must_include} <= {item["event_id"] for item in doc["evidence"]}


def uncertain_gaps(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [g for g in doc["gaps"] if "uncertain identity attribution" in g["message"]]


@pytest.mark.parametrize("kind", ["parent id", "parent pid"])
def test_a_fallback_only_disagreement_is_disclosed_but_does_not_disprove_the_link(shipped, kind):
    """P6. A pid_start_time event of cat names another parent, or a positive parent PID that is not bash's. Its identity
    attribution is uncertain, so it neither proves the start wrong nor breaks the required lineage."""
    events = l1()
    odd = cat_read(parent="other", attributes=FALLBACK) if kind == "parent id" else cat_read(ppid=9999, attributes=FALLBACK)
    events[3] = odd
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("bash", "cat")]
    assert edge["basis"] == "inferred" and edge["evidence_event_ids"] == [events[2].event_id]
    assert "uncertain" in edge["note"] and "does not disprove the link" in edge["note"]
    assert "disagree about its parent" not in edge["note"]
    (gap,) = uncertain_gaps(doc)
    assert gap["code"] == "PARENT_NOT_OBSERVED" and f"{LIN}:bash" in gap["related"] and f"{LIN}:cat" in gap["related"]
    assert ("linux-vm-01:other" if kind == "parent id" else "parent PID 9999") in gap["message"]       # nothing dropped
    assert ("linux-vm-01:other" if kind == "parent id" else "parent PID 9999") in edge["note"]
    assert not any("required lineage" in g["message"] for g in doc["gaps"])
    assert any(g["code"] == "IDENTITY_INFERRED" for g in doc["gaps"])
    assert doc["confidence"] == "medium"
    evidence_is_exact(doc, events, odd)


def test_a_child_of_lineage_is_not_disproved_by_a_fallback_event(shipped, tmp_path):
    """L8."""
    events = l1()
    odd = lin("dns_query", "bash", 1.5, parent="other", binary=BASH, dns={"query": "lab.local"}, attributes=FALLBACK)
    events.insert(2, odd)
    pipe = Pipe([child_of_rule(tmp_path)])
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    assert parent_edges(doc)[("py", "bash")]["basis"] == "inferred"
    assert len(uncertain_gaps(doc)) == 1 and not any("required lineage" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "medium"
    evidence_is_exact(doc, events, odd)


@pytest.mark.parametrize("native", ["parent id", "parent pid"])
def test_a_native_contradiction_beside_a_fallback_one_is_still_definitive(shipped, native):
    events = l1()
    native_event = cat_read(parent="other") if native == "parent id" else cat_read(ppid=9999)
    fallback_event = lin("dns_query", "cat", 2.2, parent="third", binary=CAT, dns={"query": "lab.local"}, attributes=FALLBACK)
    pipe = Pipe(shipped)
    pipe.feed(*events[:3], native_event, fallback_event, *events[4:])
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("bash", "cat")]
    assert edge["basis"] == "inferred" and "disagree about its parent" in edge["note"]
    assert f"{LIN}:third" in " ".join(g["message"] for g in doc["gaps"])       # the uncertain observation is not dropped
    assert not uncertain_gaps(doc)
    assert any("required lineage" in g["message"] for g in doc["gaps"]) and doc["confidence"] == "low"
    evidence_is_exact(doc, [*events[:3], native_event, fallback_event, *events[4:]], native_event, fallback_event)


def test_a_disagreement_about_a_placeholder_child_is_uncertain(shipped):
    """cat's start was never seen, so none of its events is an observation of a native identity (missing metadata counts
    as native only for a process the graph saw starting)."""
    events = l1()
    other = lin("dns_query", "cat", 2.2, parent="other", binary=CAT, dns={"query": "lab.local"})
    pipe = Pipe(shipped)
    pipe.feed(*events[:2], events[3], other, *events[4:])
    doc = pipe.only_document()
    check(doc)
    assert next(n for n in doc["process_nodes"] if n["process_instance_id"] == f"{LIN}:cat")["placeholder"] is True
    edge = parent_edges(doc)[("bash", "cat")]
    assert edge["basis"] == "inferred" and "does not disprove the link" in edge["note"]
    assert len(uncertain_gaps(doc)) == 1 and not any("required lineage" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "medium"


def helper_events(*extra: HostEvent) -> list[HostEvent]:
    """L1 plus 'helper', a context child of curl (outside the matched path), with the given extra helper events."""
    return l1_with_helper(lin("process_start", "helper", 3.5, parent="curl", binary=CAT), *extra)


def test_an_off_path_native_disagreement_discloses_without_lowering_confidence(shipped):
    odd = lin("dns_query", "helper", 3.6, parent="other", binary=CAT, dns={"query": "lab.local"})
    pipe = Pipe(shipped)
    pipe.feed(*helper_events(odd))
    doc = pipe.only_document()
    check(doc)
    edge = parent_edges(doc)[("curl", "helper")]
    assert edge["basis"] == "inferred" and "disagree about its parent" in edge["note"]
    assert any("helper" in g["message"] and "disagree" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "high"                 # off the matched path, and no identity doubt


def test_an_off_path_fallback_disagreement_is_medium_through_the_identity_cap(shipped):
    odd = lin("dns_query", "helper", 3.6, parent="other", binary=CAT, dns={"query": "lab.local"}, attributes=FALLBACK)
    pipe = Pipe(shipped)
    pipe.feed(*helper_events(odd))
    doc = pipe.only_document()
    check(doc)
    assert "does not disprove the link" in parent_edges(doc)[("curl", "helper")]["note"]
    assert len(uncertain_gaps(doc)) == 1 and doc["confidence"] == "medium"


def test_a_fallback_disagreement_cannot_stand_in_for_missing_support(shipped):
    """cat's start left the cache and the only included event of cat names another parent, with a fallback identity.
    Nothing legitimate names bash: the link is omitted, the required lineage is unproven, so low wins over the
    medium that the identity doubt alone would give."""
    events = l1()
    odd = cat_read(parent="other", attributes=FALLBACK)
    events[3] = odd
    pipe = Pipe(shipped, graph=ProcessGraph(max_events=3))
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    assert ("bash", "cat") not in parent_edges(doc)
    assert any("required lineage" in g["message"] for g in doc["gaps"])
    assert any(g["code"] == "IDENTITY_INFERRED" for g in doc["gaps"]) and doc["confidence"] == "low"
    evidence_is_exact(doc, events, odd)


def test_a_step_bound_to_the_ancestor_itself_needs_no_link(shipped):
    """The read step is descendant_of the shell with include_self: bash may read the canary itself."""
    events = [lin("process_start", "py", 0, parent="login", binary=PY), lin("process_start", "bash", 1, parent="py", binary=BASH),
              lin("file_access", "bash", 1.5, parent="py", binary=BASH, file={"path": "/lab/protected/confidential.txt", "operation": "read"}),
              lin("process_start", "curl", 3, parent="bash", binary=CURL), lin("network_connect", "curl", 4, parent="bash", binary=CURL)]
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    check(doc)
    assert doc["rule_matches"][0]["rule_id"] == "NX-LIN-001" and doc["rule_matches"][0]["bindings"]["read"] == events[2].event_id
    assert not any("required lineage" in g["message"] for g in doc["gaps"]) and doc["confidence"] == "high"


def test_an_evidence_backed_required_lineage_with_inferred_links_is_medium_not_low(shipped):
    """cat's start left the cache; a native file event names bash. The link is inferred (not from a start) but it is
    evidence-backed, so the lineage is established with doubt: medium, and no lineage gap."""
    pipe = Pipe(shipped, graph=ProcessGraph(max_events=3))
    pipe.feed(*l1())
    doc = pipe.only_document()
    check(doc)
    assert parent_edges(doc)[("bash", "cat")]["basis"] == "inferred"
    assert not any("required lineage" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "medium"


def test_a_lineage_that_rests_on_a_placeholder_link_is_established_with_doubt(shipped):
    """mid is a placeholder created from its own event, which names py: py -> mid is inferred but present."""
    hidden = lin("dns_query", "mid", 0.5, parent="py", binary="<unknown>", dns={"query": "lab.local"})
    pipe = Pipe(shipped)
    pipe.feed(*l1_through(hidden))
    doc = pipe.only_document()
    assert {k: v["basis"] for k, v in parent_edges(doc).items() if k[1] in ("mid", "bash")} == {
        ("py", "mid"): "inferred", ("mid", "bash"): "inferred"}
    assert doc["confidence"] == "medium"


def test_an_identity_doubt_on_a_bound_step_or_a_same_lineage_is_medium_not_low(shipped):
    """Deferred (README, open decisions): whether this should ever be low. Today only the lineage is audited."""
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "login", -1, binary=SYSTEMD), lin("process_start", "bin", 0, parent="login", binary=LAB_BIN),
              lin("network_connect", "bin", 1, parent="login", binary=LAB_BIN, attributes=FALLBACK))
    doc = pipe.only_document()
    assert doc["rule_matches"][0]["rule_id"] == "NX-LIN-003"
    assert any(g["code"] == "IDENTITY_INFERRED" for g in doc["gaps"]) and doc["confidence"] == "medium"
    pipe = Pipe(shipped)
    pipe.feed(*l1(net=FALLBACK))
    assert pipe.only_document()["confidence"] == "medium"


def test_single_and_threshold_rules_have_no_lineage_to_lose(shipped):
    pipe = Pipe(shipped, WIN)
    pipe.feed(win("process_start", "lab", 1, parent="gone", binary="C:\\Lab\\bin\\lab-test.exe"))
    doc = pipe.only_document()
    assert doc["rule_matches"][0]["rule_id"] == "NX-WIN-002" and doc["confidence"] == "high"    # the root's own parent
    pipe = Pipe(shipped, WIN)
    pipe.feed(win("process_start", "lab", 1, parent="gone", binary="C:\\Lab\\bin\\lab-test.exe", attributes=FALLBACK))
    doc = pipe.only_document()
    assert doc["rule_matches"][0]["rule_id"] == "NX-WIN-002" and doc["confidence"] == "medium"   # incident-wide cap
    pipe = Pipe(shipped, strict=False)
    pipe.feed(lin("process_start", "sh", 0, binary=BASH), lin("process_start", "scan", 0.5, parent="sh", binary=PY), *scan(1, 15))
    assert pipe.only_document()["confidence"] == "high"


def threshold_chain(shipped, *, min_distinct: int, tmp_path=None, odd_parent: bool = False):
    """sh -> mid -> scan, where scan connects to many ports (a threshold rule has no lineage to require)."""
    rule, limits = shipped, None
    if tmp_path is not None:
        data = yaml.safe_load((RULES / "NX-LIN-002.yaml").read_text(encoding="utf-8"))
        data["threshold"].update(min_distinct=min_distinct, window_seconds=60)
        (tmp_path / "NX-LIN-002.yaml").write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        rule, limits = [load_rule(tmp_path / "NX-LIN-002.yaml")], EngineLimits(max_values_per_key=200)
    head = [lin("process_start", "sh", 0, binary=BASH), lin("process_start", "mid", 0.2, parent="sh", binary="/usr/bin/make"),
            lin("process_start", "scan", 0.4, parent="mid", binary=PY)]
    ports = [lin("network_connect", "scan", 1 + 0.01 * i, parent="other" if odd_parent and i == 3 else "mid", binary=PY,
                 network={"src_port": 30000 + i, "dst_port": 1000 + i}) for i in range(min_distinct)]
    pipe = Pipe(rule, engine_limits=limits)
    pipe.feed(*head, *ports)
    doc = pipe.only_document()
    check(doc)
    assert doc["rule_matches"][0]["rule_id"] == "NX-LIN-002" and doc["root_process_instance_id"] == f"{LIN}:sh"
    return doc


def test_an_omitted_path_link_that_no_rule_requires_is_medium_not_low(shipped, tmp_path):
    """198 bound witnesses leave room for the starts of sh and scan only: mid's start is dropped, so sh -> mid has no
    evidence while mid -> scan (scan's start names mid) is observed. A threshold rule requires no lineage."""
    doc = threshold_chain(shipped, min_distinct=198, tmp_path=tmp_path)
    assert ("sh", "mid") not in parent_edges(doc) and parent_edges(doc)[("mid", "scan")]["basis"] == "observed"
    assert "EVIDENCE_TRUNCATED" in gap_codes(doc) and len(parent_gaps(doc, "sh", "mid")) == 1
    assert not any("required lineage" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "medium"


def test_a_contradicted_path_link_that_no_rule_requires_is_medium_not_low(shipped):
    doc = threshold_chain(shipped, min_distinct=15, odd_parent=True)
    assert parent_edges(doc)[("mid", "scan")]["basis"] == "inferred"
    assert any(g["code"] == "PARENT_NOT_OBSERVED" and "disagree" in g["message"] for g in doc["gaps"])
    assert not any("required lineage" in g["message"] for g in doc["gaps"])
    assert doc["confidence"] == "medium"


def test_threshold_witnesses_below_the_minimum_are_an_invalid_detection(shipped):
    """Truncation can cut witnesses, never below min_distinct (startup check). A match that binds fewer than the
    minimum cannot prove its threshold: it is refused, not published with a lower confidence."""
    pipe = Pipe(shipped)
    events = [lin("process_start", "sh", 0, binary=BASH), lin("process_start", "scan", 0.5, parent="sh", binary=PY), *scan(1, 15)]
    pipe.feed(*events[:-1])
    pipe.graph.apply(events[-1])
    result = pipe.engine.evaluate(pipe.graph, events[-1])
    (match,) = result.matches
    keep = [step for step in match.bindings if match.bindings[step] != match.trigger_event_id][:13] + [
        next(step for step in match.bindings if match.bindings[step] == match.trigger_event_id)]
    partial = dataclasses.replace(match, bindings={k: match.bindings[k] for k in keep}, events={k: match.events[k] for k in keep})
    with pytest.raises(IncidentBuilderError, match="fewer than min_distinct"):
        pipe.builder.process(pipe.graph, events[-1], EngineResult(matches=(partial,)))
    assert pipe.builder.incident_ids() == ()


def test_an_omitted_link_outside_the_matched_path_leaves_confidence_high(shipped):
    """helper (a context child of bash) lost its start from the cache and no other event of it names a parent."""
    graph = ProcessGraph(max_events=5)
    events = l1()
    helper_start = lin("process_start", "helper", 1.5, parent="bash", binary=CAT)
    helper_file = lin("file_access", "helper", 3.5, binary=CAT, file={"path": "/tmp/h", "operation": "write"})
    pipe = Pipe(shipped, graph=graph)
    pipe.feed(*events[:2], helper_start, *events[2:5], helper_file, events[5])
    assert graph.events.get(helper_start.event_id) is None and graph.events.get(events[2].event_id) is not None
    doc = pipe.only_document()
    check(doc)
    assert ("bash", "helper") not in parent_edges(doc) and len(parent_gaps(doc, "bash", "helper")) == 1
    assert doc["confidence"] == "high"


# ================================================================== stored identity resolution after eviction
# The graph keeps ``node.identity_resolution`` when it saw a process start with a fallback identity, also after that
# start event left its cache. The Linux adapter never produces this for a start (exec events are native, procFS starts
# are placeholders, and a fallback only attributes kprobe events); the Windows adapter is only specified. The inputs
# below are valid synthetic HostEvents, used to keep the builder consistent with what the graph still knows.
FALLBACK = {"identity_resolution": "pid_start_time"}


def idi_gaps(doc: dict[str, Any], name: str) -> list[dict[str, Any]]:
    return [g for g in doc["gaps"] if g["code"] == "IDENTITY_INFERRED" and f"{LIN}:{name}" in g["related"]]


@pytest.mark.parametrize("cached", [True, False])
def test_a_parent_with_a_stored_fallback_identity_keeps_its_gap_and_cap_when_its_start_left_the_cache(shipped, cached):
    helper = lin("process_start", "helper", -1, binary=BASH, attributes=FALLBACK)
    events = l1()
    events[0] = lin("process_start", "py", 0, parent="helper", binary=PY)
    pipe = Pipe(shipped, graph=ProcessGraph(max_events=100 if cached else 6))
    pipe.feed(helper, *events)
    assert (pipe.graph.events.get(helper.event_id) is not None) == cached
    doc = pipe.only_document()
    check(doc)
    assert doc["root_process_instance_id"] == f"{LIN}:helper" and not doc["process_nodes"][0]["placeholder"]
    edge = parent_edges(doc)[("helper", "py")]
    assert edge["basis"] == "inferred" and "'pid_start_time'" in edge["note"]
    assert len(idi_gaps(doc, "helper")) == 1                       # one gap, whether or not the event is included
    assert doc["confidence"] == "medium"


def test_an_off_path_child_with_a_stored_fallback_identity_caps_the_incident(shipped):
    """helper's start (fallback identity) was the oldest event and left the cache; a native file event names curl."""
    start = lin("process_start", "helper", 3.5, parent="curl", binary=CAT, attributes=FALLBACK)
    activity = lin("file_access", "helper", 3.6, parent="curl", binary=CAT, file={"path": "/tmp/h", "operation": "write"})
    events = l1()
    pipe = Pipe(shipped, graph=ProcessGraph(max_events=6))
    pipe.feed(start, *events[:5], activity, events[5])
    assert pipe.graph.events.get(start.event_id) is None
    doc = pipe.only_document()
    check(doc)
    assert next(n for n in doc["process_nodes"] if n["process_instance_id"] == f"{LIN}:helper")["role"] == "context"
    assert len(idi_gaps(doc, "helper")) == 1
    (written,) = [r for r in doc["relationships"] if r["type"] == "ACCESSED_FILE" and r["from"] == f"{LIN}:helper"]
    assert written["basis"] == "inferred" and "'pid_start_time'" in written["note"]
    assert doc["confidence"] == "medium"


def test_activity_of_a_process_with_a_stored_fallback_identity_is_inferred(shipped):
    """cat is bound by its file event (native); its start, which carried the fallback identity, left the cache."""
    events = l1()
    events[2] = lin("process_start", "cat", 2, parent="bash", binary=CAT, attributes=FALLBACK)
    pipe = Pipe(shipped, graph=ProcessGraph(max_events=3))
    pipe.feed(*events)
    assert pipe.graph.events.get(events[2].event_id) is None
    doc = pipe.only_document()
    check(doc)
    (read,) = [r for r in doc["relationships"] if r["type"] == "ACCESSED_FILE"]
    assert read["basis"] == "inferred" and "'pid_start_time'" in read["note"]
    assert len(idi_gaps(doc, "cat")) == 1
    link = parent_edges(doc)[("bash", "cat")]          # also inferred: the start is gone; the note says both doubts
    assert link["basis"] == "inferred" and "'pid_start_time'" in link["note"] and "start is not included" in link["note"]
    assert [r["basis"] for r in doc["relationships"] if r["type"] == "CONNECTED_TO"] == ["observed"]   # curl is native


def test_a_native_process_with_a_fallback_event_gets_no_duplicate_gap(shipped):
    """The included event already carries the doubt; the stored value adds nothing."""
    events = l1(net={"identity_resolution": "pid_start_time"})
    pipe = Pipe(shipped)
    pipe.feed(*events)
    doc = pipe.only_document()
    assert len(idi_gaps(doc, "curl")) == 1 and "stored" not in idi_gaps(doc, "curl")[0]["message"]


def test_truncation_can_lower_confidence_by_removing_the_evidence_of_a_path_link(shipped, tmp_path):
    """Truncation never lowers confidence by itself, but the bound events fill the incident here: the start of mid, a
    process on the path between the root and the scanner, is dropped, so its link is omitted on the matched path."""
    rule = yaml.safe_load((RULES / "NX-LIN-002.yaml").read_text(encoding="utf-8"))
    rule["threshold"].update(min_distinct=199, window_seconds=60)
    path = tmp_path / "NX-LIN-002.yaml"
    path.write_text(yaml.safe_dump(rule, sort_keys=False), encoding="utf-8")
    head = [lin("process_start", "sh", 0, binary=BASH), lin("process_start", "mid", 0.2, parent="sh", binary="/usr/bin/make"),
            lin("process_start", "scan", 0.4, parent="mid", binary=PY)]
    ports = [lin("network_connect", "scan", 1 + 0.01 * i, parent="mid", binary=PY,
                 network={"src_port": 30000 + i, "dst_port": 1000 + i}) for i in range(199)]
    pipe = Pipe([load_rule(path)], engine_limits=EngineLimits(max_values_per_key=200))
    pipe.feed(*head, *ports)
    doc = pipe.only_document()
    check(doc)
    assert len(doc["evidence"]) == MAX_EVIDENCE and "EVIDENCE_TRUNCATED" in gap_codes(doc)
    assert ("sh", "mid") not in parent_edges(doc) and len(parent_gaps(doc, "sh", "mid")) == 1
    scan_link = parent_edges(doc)[("mid", "scan")]                          # the bound events still name mid ...
    assert scan_link["basis"] == "inferred" and "process start is not included" in scan_link["note"]   # ... not its start
    assert doc["confidence"] == "medium"
