"""A4b-B incident aggregation: fresh merging by root, repeats by suppression key, orphan promotion, rollover, response
candidates, bounds, atomicity, frozen-version interleavings and the optional suppression recorder.

Shared conventions: the root of every scenario is ``sh``; a threshold rule counts a child process of it (``scan``,
``scan2``), a sequence/threshold detection by another process under ``sh`` joins the SAME incident while its window is
open. ``check`` is the A4a evidence invariant gate; every published document goes through it.
"""
from __future__ import annotations

import dataclasses
import shutil
from datetime import timedelta

import pytest
from nexus_endpoint_core import EngineLimits, EngineResult, SuppressedMatch, load_rules
from nexus_endpoint_core.engine import check_match_consistency, check_suppressed_consistency, suppression_key
from nexus_endpoint_core.incident import (MAX_EVIDENCE, BuilderStats, IncidentBuilder, IncidentBuilderError, IncidentLimits,
                                          _Unrepresentable)
from test_incident_a4a import NOW, BASH, CURL, LAB_BIN, LIN, PY, RULES, Pipe, check, counter_ids, gap_codes, l1, lin, scan

SH = f"{LIN}:sh"


FAMILY = """id: NX-LIN-10{i}
version: "1.0"
title: Lab family {i} binary executes
kind: single
os: [linux]
severity: high
technique_ids: [T1204.002]
window_seconds: 1
context:
  max_ancestors: 2
  max_descendant_depth: 1
  incident_window_seconds: 120
steps:
  - step: bin
    event_type: process_start
    where:
      binary: {{ prefix_any: ["/lab/fam{i}/"] }}
response:
  action: terminate_process
  target_step: bin
"""


@pytest.fixture(scope="module")
def shipped(tmp_path_factory):
    """The shipped rules plus six test-only single rules (NX-LIN-101..106, each with a response) so that several fresh
    matches of one root can be produced without bending the engine."""
    directory = tmp_path_factory.mktemp("rules")
    for path in RULES.glob("*.yaml"):
        shutil.copy(path, directory)
    for i in range(1, 7):
        (directory / f"NX-LIN-10{i}.yaml").write_text(FAMILY.format(i=i), encoding="utf-8")
    return load_rules(directory, strict=True)


def fam(i: int, proc: str, t: float):
    """A start of family ``i``: a fresh match of NX-LIN-10<i> with the process ``proc`` as response target."""
    return lin("process_start", proc, t, parent="sh", binary=f"/lab/fam{i}/x")


def sh_start(t: float = 0.0):
    return lin("process_start", "sh", t, binary=BASH)


def lab(proc: str, t: float):
    """An NX-LIN-003 story under ``sh``: the lab binary ``proc`` starts, then connects out (target = that process)."""
    return [lin("process_start", proc, t, parent="sh", binary=LAB_BIN),
            lin("network_connect", proc, t + 1, parent="sh", binary=LAB_BIN)]


def threshold_pipe(shipped, n: int = 15, **builder):
    pipe = Pipe(shipped, **builder)
    pipe.feed(sh_start(), lin("process_start", "scan", 0.5, parent="sh", binary=PY), *scan(1, n))
    return pipe


def docs(pipe: Pipe) -> list[dict]:
    out = [p.to_dict() for p in pipe.builder.flush()]
    for doc in out:
        check(doc)
    return out


def snapshot_of(pipe: Pipe):
    """Everything that must not change when a call is refused."""
    b = pipe.builder
    return (b.incident_ids(), b.stats(), dict(b.retained_sizes()), dict(b.state_sizes()),
            {i: (s.close_at, s.dirty, s.stale, s.snapshot, s.body) for i, s in b._incidents.items()},
            dict(b._keys), dict(b._by_root))


def matched_ids(doc: dict) -> set[str]:
    return {e["event_id"] for e in doc["evidence"] if e["role"] == "matched"}


# ================================================================== fresh merging and several rule matches
def test_fresh_matches_of_one_root_are_one_incident_with_several_rule_matches(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(*lab("bin", 20))
    stats = pipe.builder.stats()
    assert (stats.incidents_created, stats.merges_fresh) == (1, 1)
    (doc,) = docs(pipe)
    assert [m["rule_id"] for m in doc["rule_matches"]] == ["NX-LIN-002", "NX-LIN-003"]
    assert doc["root_process_instance_id"] == SH
    assert doc["severity"] == "high" and doc["technique_ids"] == ["T1046", "T1204.002", "T1071"]
    bound = {e for m in doc["rule_matches"] for e in m["bindings"].values()}
    assert matched_ids(doc) == bound                          # matched if and only if some rule match binds it
    assert doc["local_response"]["target_process_instance_id"] == f"{LIN}:bin"     # one distinct target: named
    roles = {n["process_instance_id"]: n["role"] for n in doc["process_nodes"]}
    assert roles[SH] == "root" and roles[f"{LIN}:bin"] == "matched" and roles[f"{LIN}:scan"] == "matched"


def test_a_single_match_incident_is_unchanged_by_merging_support(shipped):
    """No merge happens: the document is the A4a one (response text, header, gaps)."""
    pipe = Pipe(shipped)
    pipe.feed(*l1())
    (doc,) = docs(pipe)
    assert len(doc["rule_matches"]) == 1 and doc["related_incident_ids"] == []
    assert doc["local_response"] == {"action": "none", "status": "not_requested"}
    pipe2 = Pipe(shipped)
    pipe2.feed(sh_start(), *lab("bin", 1))
    (doc2,) = docs(pipe2)
    assert doc2["local_response"]["detail"] == ("rule NX-LIN-003 requests terminate_process; not submitted: A4a has no "
                                                "response gate (A6), nothing was executed or evaluated")


def test_a_merge_is_atomic_with_the_rest_of_the_call_and_keeps_the_incident_id(shipped):
    pipe = threshold_pipe(shipped)
    (first,) = pipe.builder.flush()
    pipe.builder.ack(first)
    pipe.feed(*lab("bin", 20))
    (second,) = pipe.builder.flush()
    assert (second.incident_id, second.version) == (first.incident_id, 2)
    check(second.to_dict())
    assert len(first.to_dict()["rule_matches"]) == 1 and len(second.to_dict()["rule_matches"]) == 2


def test_a_duplicate_detection_changes_nothing(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), *lab("bin", 1))
    result = pipe.results[-1]
    before = snapshot_of(pipe)
    pipe.builder.process(pipe.graph, pipe.graph and result.matches[0].events["net"], result)      # the same result again
    stats = pipe.builder.stats()
    assert stats.matches_duplicate == 1 and stats.merges_fresh == 0
    assert snapshot_of(pipe)[0] == before[0] and len(docs(pipe)[0]["rule_matches"]) == 1


# ================================================================== repeats: single, sequence and threshold
def test_a_threshold_repeat_adds_context_and_no_rule_match(shipped):
    pipe = threshold_pipe(shipped, 15)
    pipe.feed(*scan(2, 3))                                                 # 3 more ports: 3 repeats
    stats = pipe.builder.stats()
    assert (stats.repeats_merged, stats.context_added, stats.repeats_unsupported) == (3, 3, 0)
    (doc,) = docs(pipe)
    assert len(doc["rule_matches"]) == 1 and len(matched_ids(doc)) == 15
    assert len([e for e in doc["evidence"] if e["role"] == "context" and e["event"]["event_type"] == "network_connect"]) == 3


def test_a_sequence_repeat_is_context(shipped):
    pipe = Pipe(shipped)
    pipe.feed(*l1())
    pipe.feed(lin("network_connect", "curl", 10, parent="bash", binary=CURL))
    assert pipe.results[-1].suppressed, "the second connect is a suppressed repeat of the sequence"
    assert pipe.builder.stats().repeats_merged == 1
    (doc,) = docs(pipe)
    assert len(doc["rule_matches"]) == 1
    assert matched_ids(doc) == set(doc["rule_matches"][0]["bindings"].values())
    assert len([e for e in doc["evidence"] if e["event"]["event_type"] == "network_connect"]) == 2


def test_a_single_rule_repeat_is_context(shipped):
    from test_incident_a4b_prerequisites import CMD, LAB_WIN
    from test_incident_a4a import WIN, win
    pipe = Pipe(shipped, WIN)
    pipe.feed(win("process_start", "shell", 0, binary=CMD), win("process_start", "lab1", 1, parent="shell", binary=LAB_WIN))
    pipe.feed(win("process_start", "lab2", 1.2, parent="shell", binary=LAB_WIN))
    assert pipe.results[-1].suppressed and pipe.builder.stats().repeats_merged == 1
    (doc,) = docs(pipe)
    assert len(doc["rule_matches"]) == 1
    assert len(matched_ids(doc)) == 1 and doc["local_response"]["target_process_instance_id"] == f"{WIN}:lab1"


def test_the_first_repeat_after_a_frozen_version_waits_for_the_next_version(shipped):
    pipe = threshold_pipe(shipped)
    (v1,) = pipe.builder.flush()
    pipe.feed(*scan(2, 2))
    assert pipe.builder.flush() == (v1,)                                    # the pending version is returned unchanged
    pipe.builder.ack(v1)
    (v2,) = pipe.builder.flush()
    assert (v2.version, len(v2.to_dict()["evidence"]) - len(v1.to_dict()["evidence"])) == (2, 2)
    check(v2.to_dict())


def test_many_repeats_before_one_flush_cost_one_version(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(*scan(2, 40))
    assert pipe.builder.stats().versions_frozen == 0
    (doc,) = docs(pipe)
    assert doc["incident_version"] == 1 and pipe.builder.stats().versions_frozen == 1


# ================================================================== suppression identity
def test_same_root_distinct_counting_processes_have_distinct_keys(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), lin("process_start", "scan", 0.5, parent="sh", binary=PY),
              lin("process_start", "scan2", 0.6, parent="sh", binary=PY), *scan(1, 15), *scan(1.05, 15, proc="scan2"))
    assert pipe.builder.stats().incidents_created == 1 and pipe.builder.stats().merges_fresh == 1
    keys = sorted(pipe.builder._keys)
    assert keys == [("NX-LIN-002", f"{LIN}:scan"), ("NX-LIN-002", f"{LIN}:scan2")]
    pipe.feed(*scan(5, 1, proc="scan2"))                                     # a repeat of scan2's detection
    assert pipe.builder.stats().repeats_merged == 1
    (doc,) = docs(pipe)
    assert [m["rule_id"] for m in doc["rule_matches"]] == ["NX-LIN-002", "NX-LIN-002"]
    assert len(doc["technique_ids"]) == 1


def test_single_and_sequence_keys_are_rule_and_root_threshold_is_rule_and_counting_process(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(*scan(2, 1))
    threshold_repeat = pipe.results[-1].suppressed[0]
    assert suppression_key(threshold_repeat.match) == ("NX-LIN-002", f"{LIN}:scan") != ("NX-LIN-002", SH)
    seq = Pipe(shipped)
    seq.feed(*l1())
    (match,) = seq.matches()
    assert suppression_key(match) == ("NX-LIN-001", match.root_process_instance_id)


def test_the_repeat_goes_to_the_incident_that_owns_its_key_after_a_rollover(shipped):
    pipe = threshold_pipe(shipped, limits=IncidentLimits(max_rule_matches=1))
    pipe.feed(fam(1, "f1", 20))                                              # a 2nd match does not fit: related incident
    assert pipe.builder.stats().merges_overflowed == 1 and len(pipe.builder.incident_ids()) == 2
    first, second = pipe.builder.incident_ids()
    pipe.feed(*scan(25, 15, step=0.1))                                       # a dense burst: a repeat of the threshold -> its owner
    assert pipe.builder._keys[("NX-LIN-002", f"{LIN}:scan")] == first
    assert pipe.builder._keys[("NX-LIN-101", SH)] == second
    out = {d["incident_id"]: d for d in docs(pipe)}
    assert len([e for e in out[first]["evidence"] if e["event"]["event_type"] == "network_connect"]) > 15
    assert len([e for e in out[second]["evidence"] if e["event"]["event_type"] == "network_connect"]) == 0
    assert out[second]["related_incident_ids"] == [first] and out[first]["related_incident_ids"] == []


# ================================================================== shared matched / context evidence
def test_an_event_bound_later_is_promoted_from_context_to_matched_without_duplicates(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), fam(1, "f1", 1))                                   # f1's start is matched
    pipe.feed(fam(2, "f2", 2))                                               # a second match: the same root, another rule
    (doc,) = docs(pipe)
    ids = [e["event_id"] for e in doc["evidence"]]
    assert len(ids) == len(set(ids))
    bound = {e for m in doc["rule_matches"] for e in m["bindings"].values()}
    assert matched_ids(doc) == bound and len(doc["rule_matches"]) == 2
    assert {n["process_instance_id"]: n["role"] for n in doc["process_nodes"]}[f"{LIN}:f2"] == "matched"


def test_a_repeat_event_that_is_already_bound_stays_matched(shipped):
    pipe = threshold_pipe(shipped, 15)
    (match,) = pipe.matches()
    bound = dict(match.events)
    repeat = pipe.results[-1]
    # re-feed the engine's own repeat object shape: a repeat whose bound events are all already matched
    suppressed = SuppressedMatch(rule=match.rule, root_process_instance_id=match.root_process_instance_id,
                                 matched_at=match.matched_at, trigger_event_id=match.trigger_event_id,
                                 bindings=dict(match.bindings), events=bound, match=match)
    pipe.builder.process(pipe.graph, bound["hit_015"], EngineResult((), (suppressed,)))
    assert pipe.builder.stats().repeats_duplicate == 1 and repeat is not None
    (doc,) = docs(pipe)
    assert len(matched_ids(doc)) == 15


# ================================================================== conflicting event identities
def liar_repeat(pipe: Pipe) -> tuple[SuppressedMatch, object]:
    """A repeat of the incident's threshold in which one already-retained witness is told differently (same id, another pid)."""
    pipe.feed(*scan(2, 1))
    repeat = pipe.results[-1].suppressed[0]
    retained = {e.event_id for e in pipe.builder._incidents[pipe.builder.incident_ids()[0]].snapshot.chosen}
    step = next(k for k, e in repeat.events.items() if e.event_id in retained)
    witness = repeat.events[step]
    liar = witness.model_copy(update={"pid": witness.pid + 1})
    inner = dataclasses.replace(repeat.match, events={**repeat.match.events, step: liar})
    return SuppressedMatch(rule=repeat.rule, root_process_instance_id=repeat.root_process_instance_id,
                           matched_at=repeat.matched_at, trigger_event_id=repeat.trigger_event_id,
                           bindings=dict(repeat.bindings), events={**repeat.events, step: liar}, match=inner), witness


def test_a_repeat_that_contradicts_retained_evidence_is_refused_not_substituted(shipped):
    for strict in (True, False):
        pipe = threshold_pipe(shipped, strict=strict)
        repeat, witness = liar_repeat(pipe)
        before = snapshot_of(pipe)
        event = scan(9, 1)[0]
        if strict:
            with pytest.raises(IncidentBuilderError, match="one event id is one event"):
                pipe.builder.process(pipe.graph, event, EngineResult((), (repeat,)))
        else:
            pipe.builder.process(pipe.graph, event, EngineResult((), (repeat,)))
            assert pipe.builder.stats().matches_unrepresentable == 1
        assert snapshot_of(pipe)[0] == before[0] and snapshot_of(pipe)[4] == before[4]
        stored = pipe.builder._incidents[pipe.builder.incident_ids()[0]].snapshot.chosen
        assert next(e for e in stored if e.event_id == witness.event_id).pid == witness.pid     # never substituted


def test_a_fresh_merge_that_contradicts_retained_evidence_is_refused(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), fam(1, "f1", 1))
    retained = pipe.builder._incidents[pipe.builder.incident_ids()[0]].snapshot.chosen
    sh_event = next(e for e in retained if e.process_instance_id == SH)             # the root's start, as retained
    start2 = fam(2, "f2", 2)
    pipe.graph.apply(start2)
    (second,) = pipe.engine.evaluate(pipe.graph, start2).matches
    # a second detection whose bound event carries the id of the root's start but the content of f2's start
    liar = start2.model_copy(update={"event_id": sh_event.event_id})
    forged = dataclasses.replace(second, bindings={"bin": liar.event_id}, events={"bin": liar}, trigger_event_id=liar.event_id)
    before = snapshot_of(pipe)
    with pytest.raises(IncidentBuilderError, match="one event id is one event"):
        pipe.builder.process(pipe.graph, start2, EngineResult((forged,), ()))
    assert snapshot_of(pipe)[0] == before[0] and snapshot_of(pipe)[4] == before[4]
    lenient = IncidentBuilder(pipe.engine, os="linux", id_factory=counter_ids(), strict=False)
    lenient.process(pipe.graph, start2, EngineResult((forged,), ()))
    assert lenient.stats().matches_unrepresentable == 1 and lenient.incident_ids() == ()


# ================================================================== orphan promotion and refusal
def orphan_pipe(shipped, **builder):
    """The engine saw the fresh detection, the builder did not (refused, dropped or lost): the next hit is an orphan."""
    pipe = Pipe(shipped, **builder)
    events = [sh_start(), lin("process_start", "scan", 0.5, parent="sh", binary=PY), *scan(1, 15)]
    for event in events:
        pipe.graph.apply(event)
        pipe.engine.evaluate(pipe.graph, event)
    return pipe


def test_an_orphan_repeat_is_promoted_as_a_detection_of_its_own(shipped):
    pipe = orphan_pipe(shipped)
    pipe.feed(*scan(2, 1))
    stats = pipe.builder.stats()
    assert (stats.repeats_orphaned, stats.orphans_promoted, stats.incidents_created, stats.repeats_merged) == (1, 1, 1, 0)
    (doc,) = docs(pipe)
    assert len(doc["rule_matches"]) == 1 and len(doc["rule_matches"][0]["bindings"]) >= 15
    assert any(g["code"] == "OTHER" and "promoted on its own metadata" in g["message"] for g in doc["gaps"])
    assert doc["related_incident_ids"] == []                                 # no predecessor is known
    assert pipe.builder._keys[("NX-LIN-002", f"{LIN}:scan")] == doc["incident_id"]
    pipe.feed(*scan(3, 1))                                                   # and later repeats now merge normally
    assert pipe.builder.stats().repeats_merged == 1


def test_an_orphan_joins_the_open_incident_of_its_root(shipped):
    pipe = orphan_pipe(shipped)
    pipe.feed(*lab("bin", 3))                                                # a fresh incident for root sh
    pipe.feed(*scan(4, 1))                                                   # orphan of the threshold: joins it
    assert len(pipe.builder.incident_ids()) == 1
    (doc,) = docs(pipe)
    assert [m["rule_id"] for m in doc["rule_matches"]] == ["NX-LIN-003", "NX-LIN-002"]
    assert pipe.builder.stats().orphans_promoted == 1


def test_an_orphan_with_inconsistent_metadata_is_refused_not_promoted(shipped):
    for strict in (True, False):
        pipe = orphan_pipe(shipped, strict=strict)
        scan_event = scan(2, 1)[0]
        pipe.graph.apply(scan_event)
        result = pipe.engine.evaluate(pipe.graph, scan_event)
        (repeat,) = result.suppressed
        broken = dataclasses.replace(repeat.match, distinct_count=1)         # fewer values than min_distinct
        bad = SuppressedMatch.__new__(SuppressedMatch)
        for f in dataclasses.fields(repeat):
            object.__setattr__(bad, f.name, getattr(repeat, f.name))
        object.__setattr__(bad, "match", broken)                             # tampered after the engine built it
        if strict:
            with pytest.raises(IncidentBuilderError, match="inconsistent|cannot be represented"):
                pipe.builder.process(pipe.graph, scan_event, EngineResult((), (bad,)))
        else:
            pipe.builder.process(pipe.graph, scan_event, EngineResult((), (bad,)))
            assert pipe.builder.stats().matches_unrepresentable == 1
        assert pipe.builder.incident_ids() == () and pipe.builder.stats().orphans_promoted == 0


def test_a_repeat_without_its_engine_match_is_unsupported(shipped):
    for strict in (True, False):
        pipe = threshold_pipe(shipped, strict=strict)
        pipe.feed(*scan(2, 1))
        repeat = pipe.results[-1].suppressed[0]
        bare = SuppressedMatch(rule=repeat.rule, root_process_instance_id=repeat.root_process_instance_id,
                               matched_at=repeat.matched_at, trigger_event_id=repeat.trigger_event_id,
                               bindings=dict(repeat.bindings), events=dict(repeat.events))
        before = snapshot_of(pipe)
        if strict:
            with pytest.raises(IncidentBuilderError, match="cannot be handled"):
                pipe.builder.process(pipe.graph, scan(9, 1)[0], EngineResult((), (bare,)))
        else:
            pipe.builder.process(pipe.graph, scan(9, 1)[0], EngineResult((), (bare,)))
            assert pipe.builder.stats().repeats_unsupported == 1
        assert snapshot_of(pipe)[0] == before[0] and snapshot_of(pipe)[4] == before[4]


# ================================================================== late events and generation boundaries
def test_a_fresh_detection_after_the_window_starts_a_related_incident(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), *lab("bin", 1))                                     # incident window 120 s
    pipe.feed(*lab("bin2", 500))
    first, second = pipe.builder.incident_ids()
    out = {d["incident_id"]: d for d in docs(pipe)}
    assert out[second]["related_incident_ids"] == [first] and out[first]["related_incident_ids"] == []
    assert pipe.builder._by_root[SH] == second


def test_a_repeat_after_its_incident_was_released_is_an_orphan_with_a_predecessor(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(lin("file_access", "scan", 400, parent="sh", binary=PY))        # advances the watermark past the close
    (v,) = pipe.builder.flush()
    assert v.status == "closed"
    pipe.builder.ack(v)
    assert pipe.builder.incident_ids() == () and pipe.builder.retained_sizes()["tombstones"] == 1
    old_id = v.incident_id
    pipe.feed(*scan(2.0, 3, step=0.01))                                       # late burst, event time inside the old window
    stats = pipe.builder.stats()
    assert (stats.repeats_orphaned, stats.orphans_promoted) == (1, 1) and stats.repeats_duplicate == 0 or stats.repeats_merged >= 1
    (doc,) = docs(pipe)
    assert doc["related_incident_ids"] == [old_id]
    assert any(g["code"] == "OTHER" and "promoted" in g["message"] for g in doc["gaps"])


def test_a_late_addition_to_a_closing_incident_makes_another_closed_version_and_never_reopens(shipped):
    pipe = threshold_pipe(shipped)
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    pipe.feed(lin("file_access", "scan", 130, parent="sh", binary=PY))        # watermark past close_at + grace
    (closed,) = pipe.builder.flush()
    assert closed.status == "closed" and closed.version == 2
    pipe.feed(*scan(2.0, 2, step=0.01))                                       # event time inside the window, arrives late
    assert pipe.builder.stats().late_additions >= 1
    assert pipe.builder.flush() == (closed,)                                  # the frozen closed version is untouched
    pipe.builder.ack(closed)
    assert pipe.builder.incident_ids() != ()                                  # dirty: not released
    (again,) = pipe.builder.flush()
    assert (again.status, again.version) == ("closed", 3)
    check(again.to_dict())
    pipe.builder.ack(again)
    assert pipe.builder.incident_ids() == ()


def test_a_repeat_extends_the_window_only_with_a_detection_hit_and_never_backwards(shipped):
    pipe = threshold_pipe(shipped)
    state = pipe.builder._incidents[pipe.builder.incident_ids()[0]]
    before = state.close_at
    pipe.feed(*scan(60, 15, step=0.1))                                        # a dense burst at t=60 s: hits extend the window
    extended = state.close_at
    assert extended > before and pipe.builder.stats().repeats_merged >= 1
    pipe.feed(*scan(2.0, 3, step=0.01))                                       # an older hit never moves it back
    assert state.close_at == extended


# ================================================================== capacity rollover and context-only truncation
def test_rule_match_capacity_rolls_over_with_one_immutable_predecessor_link(shipped):
    pipe = Pipe(shipped, limits=IncidentLimits(max_rule_matches=2))
    pipe.feed(sh_start(), fam(1, "f1", 1), fam(2, "f2", 2), fam(3, "f3", 3))
    ids = pipe.builder.incident_ids()
    assert len(ids) == 2 and pipe.builder.stats().merges_overflowed == 1
    frozen = pipe.builder.flush()
    out = {p.incident_id: p.to_dict() for p in frozen}
    assert len(out[ids[0]]["rule_matches"]) == 2 and len(out[ids[1]]["rule_matches"]) == 1
    assert out[ids[1]]["related_incident_ids"] == [ids[0]] and out[ids[0]]["related_incident_ids"] == []
    assert (out[ids[0]]["status"], out[ids[1]]["status"]) == ("closed", "open")      # the rollover closed the predecessor
    for p in frozen:
        pipe.builder.ack(p)
    pipe.feed(fam(4, "f4", 4))                                                # joins the NEWEST incident of the root
    assert pipe.builder._by_root[SH] == ids[1]
    assert pipe.builder.incident_ids() == ids                                 # B1: the closed predecessor is kept until its window is due
    (newer,) = pipe.builder.flush()
    assert (newer.incident_id, newer.version, len(newer.to_dict()["rule_matches"])) == (ids[1], 2, 2)


def test_rollover_closes_the_predecessor_without_changing_its_content(shipped):
    """A4b-B follow-up (F1): a successful rollover makes the predecessor sticky-closing. Its content is not rewritten and
    it is never reopened: the next version differs from the acknowledged one in the status (and numbers) only."""
    pipe = Pipe(shipped, limits=IncidentLimits(max_rule_matches=1))
    pipe.feed(sh_start(), fam(1, "f1", 1))
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    assert v1.status == "open"
    pipe.feed(fam(2, "f2", 2))
    versions = {p.incident_id: p for p in pipe.builder.flush()}
    old, new = versions[v1.incident_id], next(p for i, p in versions.items() if i != v1.incident_id)
    assert (old.version, old.status, new.version, new.status) == (2, "closed", 1, "open")
    skip = ("status", "incident_version", "updated_at_utc")
    assert {k: v for k, v in old.to_dict().items() if k not in skip} == {k: v for k, v in v1.to_dict().items() if k not in skip}


def test_context_overflow_alone_never_creates_a_continuation(shipped):
    pipe = threshold_pipe(shipped)
    for round_ in range(8):                                                   # far more repeat events than an incident holds
        pipe.feed(*scan(2 + round_, 30, step=0.03))
    assert len(pipe.builder.incident_ids()) == 1 and pipe.builder.stats().merges_overflowed == 0
    (doc,) = docs(pipe)
    assert len(doc["evidence"]) == MAX_EVIDENCE
    assert len(matched_ids(doc)) == 15                                        # required evidence is never dropped
    (gap,) = [g for g in doc["gaps"] if g["code"] == "EVIDENCE_TRUNCATED"]
    assert "some context events are not included" in gap["message"]          # the count is not exact after a merge: not claimed
    stats = pipe.builder.stats()
    assert stats.context_truncated > 0 and stats.context_added > 0 and doc["related_incident_ids"] == []
    assert doc["confidence"] == "high"


def test_truncation_drops_lower_classes_first_and_is_deterministic(shipped):
    def run():
        pipe = threshold_pipe(shipped)
        pipe.feed(*scan(2, 230, step=0.02))
        return docs(pipe)[0]
    first, second = run(), run()
    strip = lambda d: [(e["event"]["event_type"], e["role"], e["event"]["network"]["dst_port"] if "network" in e["event"] else None)
                       for e in d["evidence"]]
    assert strip(first) == strip(second) and len(first["evidence"]) == MAX_EVIDENCE
    kinds = [e["event"]["event_type"] for e in first["evidence"]]
    assert "process_start" in kinds                                           # lifecycle outranks repeat activity


def test_processes_beyond_the_node_cap_are_dropped_with_their_events_and_counted(shipped):
    pipe = threshold_pipe(shipped)
    state = pipe.builder._incidents[pipe.builder.incident_ids()[0]]
    base = state.snapshot
    for i in range(60):                                                       # children of the root, each with an event
        start = lin("process_start", f"kid{i}", 1.0 + i * 0.001, parent="sh", binary=BASH)
        pipe.graph.apply(start)
    graph_snapshot = pipe.builder._collect(pipe.graph, base.matches[0], known={e.event_id: e for e in base.chosen})[0]
    wide = dataclasses.replace(graph_snapshot, order=(*graph_snapshot.order, *(f"{LIN}:kid{i}" for i in range(60))),
                               nodes=dict(graph_snapshot.nodes, **{f"{LIN}:kid{i}": pipe.graph.get(f"{LIN}:kid{i}")
                                                                    for i in range(60)}))
    merged = pipe.builder._merge(base, wide, fresh=False)
    assert len(merged.snapshot.order) == 50 and merged.snapshot.dropped_nodes >= 10 and merged.snapshot.inexact
    assert set(base.protected) <= set(merged.snapshot.order)                  # root and bound processes are never dropped


# ================================================================== response candidates
def test_two_distinct_response_targets_name_no_target_and_are_listed(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), fam(1, "f1", 1), fam(2, "f2", 2))
    (incident_id,) = pipe.builder.incident_ids()
    candidates = pipe.builder.response_candidates(incident_id)
    assert [c.target_process_instance_id for c in candidates] == [f"{LIN}:f1", f"{LIN}:f2"]
    assert [c.rule_id for c in candidates] == ["NX-LIN-101", "NX-LIN-102"]
    (doc,) = docs(pipe)
    response = doc["local_response"]
    assert response["action"] == "none" and response["status"] == "not_requested"
    assert "target_process_instance_id" not in response and response.get("command_id") is None
    assert "ambiguous target" in response["detail"] and f"{LIN}:f1" in response["detail"] and f"{LIN}:f2" in response["detail"]


def test_two_rules_asking_for_the_same_target_are_not_ambiguous(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), lin("process_start", "f1", 1, parent="sh", binary="/lab/fam1/x"))
    (incident_id,) = pipe.builder.incident_ids()
    assert len(pipe.builder.response_candidates(incident_id)) == 1
    (doc,) = docs(pipe)
    assert doc["local_response"]["target_process_instance_id"] == f"{LIN}:f1"


def test_the_published_target_is_not_silently_changed_by_a_later_merge(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), fam(1, "f1", 1))
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    assert v1.to_dict()["local_response"]["target_process_instance_id"] == f"{LIN}:f1"
    pipe.feed(fam(2, "f2", 2))
    (v2,) = pipe.builder.flush()
    response = v2.to_dict()["local_response"]
    assert "target_process_instance_id" not in response                       # withdrawn, never swapped to f2
    assert f"{LIN}:f2" in response["detail"] and f"{LIN}:f1" in response["detail"]


def test_a_repeat_adds_no_response_candidate(shipped):
    pipe = Pipe(shipped)
    pipe.feed(sh_start(), *lab("b1", 1))
    pipe.feed(lin("network_connect", "b1", 5, parent="sh", binary=LAB_BIN))
    assert pipe.results[-1].suppressed and pipe.builder.stats().repeats_merged == 1
    (incident_id,) = pipe.builder.incident_ids()
    assert len(pipe.builder.response_candidates(incident_id)) == 1
    with pytest.raises(IncidentBuilderError):
        pipe.builder.response_candidates("unknown")


# ================================================================== bounds
def test_retained_state_stays_within_its_bounds_under_a_storm(shipped):
    limits = IncidentLimits(max_incidents=4, max_rule_matches=3)
    pipe = Pipe(shipped, limits=limits, strict=False)
    pipe.feed(sh_start(), lin("process_start", "scan", 0.5, parent="sh", binary=PY))
    for k in range(40):
        pipe.feed(*scan(1 + k * 0.5, 20, step=0.02))
        pipe.feed(*lab(f"b{k}", 1 + k * 0.5))
    sizes, bounds = pipe.builder.retained_sizes(), pipe.builder.retained_bounds()
    assert all(sizes[k] <= bounds[k] for k in sizes), (dict(sizes), dict(bounds))
    for state in pipe.builder._incidents.values():
        assert len(state.snapshot.matches) <= 3 and len(state.snapshot.chosen) <= MAX_EVIDENCE
        assert len(state.keys) <= 3
    assert len(pipe.builder._keys) <= 4 * 3 and len(pipe.builder._by_root) <= 4


def test_the_index_entries_of_a_released_incident_are_removed(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(lin("file_access", "scan", 400, parent="sh", binary=PY))
    (v,) = pipe.builder.flush()
    assert dict(pipe.builder.retained_sizes())["suppression_keys"] == 1
    pipe.builder.ack(v)
    sizes = pipe.builder.retained_sizes()
    assert (sizes["suppression_keys"], sizes["root_index"], sizes["released_roots"]) == (0, 0, 1)


def test_limits_validate_the_new_bounds():
    for name, value in (("max_rule_matches", 0), ("max_rule_matches", True), ("max_suppression_records", -1)):
        with pytest.raises(ValueError, match=name):
            IncidentLimits(**{name: value})


# ================================================================== strict / non-strict atomicity
def mixed(pipe: Pipe):
    """A result with one good fresh match and one bad repeat (a different content under a retained event id)."""
    start = lin("process_start", "bin", 1, parent="sh", binary=LAB_BIN)
    net = lin("network_connect", "bin", 2, parent="sh", binary=LAB_BIN)
    pipe.graph.apply(start)
    pipe.engine.evaluate(pipe.graph, start)
    pipe.graph.apply(net)
    return net, pipe.engine.evaluate(pipe.graph, net)


def test_a_bad_repeat_in_a_mixed_result_commits_nothing_in_strict_mode(shipped):
    pipe = threshold_pipe(shipped)
    net, result = mixed(pipe)
    (good,) = result.matches
    pipe.feed(*scan(2, 1))
    repeat = pipe.results[-1].suppressed[0]
    broken = dataclasses.replace(repeat.match, distinct_count=1)
    bad = SuppressedMatch.__new__(SuppressedMatch)
    for f in dataclasses.fields(repeat):
        object.__setattr__(bad, f.name, getattr(repeat, f.name))
    object.__setattr__(bad, "match", broken)
    before = snapshot_of(pipe)
    with pytest.raises(IncidentBuilderError):
        pipe.builder.process(pipe.graph, net, EngineResult((good,), (bad,)))
    assert snapshot_of(pipe)[0] == before[0] and snapshot_of(pipe)[4:] == before[4:] and snapshot_of(pipe)[1] == before[1]
    lenient = IncidentBuilder(pipe.engine, os="linux", id_factory=counter_ids(), strict=False)
    lenient.process(pipe.graph, net, EngineResult((good,), (bad,)))
    assert (lenient.stats().incidents_created, lenient.stats().matches_unrepresentable) == (1, 1)


def test_an_orphan_sees_the_incident_a_fresh_match_staged_in_the_same_call(shipped):
    pipe = orphan_pipe(shipped)                                              # the engine saw the threshold; the builder did not
    nxt = scan(2, 1)[0]
    pipe.graph.apply(nxt)
    (orphan,) = pipe.engine.evaluate(pipe.graph, nxt).suppressed
    start = fam(1, "f1", 3)
    pipe.graph.apply(start)
    (fresh,) = pipe.engine.evaluate(pipe.graph, start).matches
    pipe.builder.process(pipe.graph, start, EngineResult((fresh,), (orphan,)))
    stats = pipe.builder.stats()
    assert (stats.incidents_created, stats.orphans_promoted, stats.merges_fresh) == (1, 1, 0)      # the orphan joined it
    (doc,) = docs(pipe)
    assert [m["rule_id"] for m in doc["rule_matches"]] == ["NX-LIN-101", "NX-LIN-002"]


# ================================================================== revalidation at consumption
def test_a_repeat_tampered_after_the_engine_built_it_is_revalidated(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(*scan(2, 1))
    repeat = pipe.results[-1].suppressed[0]
    check_suppressed_consistency(repeat)                                       # the engine's own is fine
    object.__setattr__(repeat.match, "counted_process_id", f"{LIN}:other")      # an engine-path object is mutable
    with pytest.raises(ValueError):
        check_suppressed_consistency(repeat)
    with pytest.raises(IncidentBuilderError):
        pipe.builder.process(pipe.graph, scan(9, 1)[0], EngineResult((), (repeat,)))


def test_graph_facts_are_checked_again_for_a_repeat(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(*scan(2, 1))
    repeat = pipe.results[-1].suppressed[0]
    object.__setattr__(repeat.match, "root_parent_missing", True)
    object.__setattr__(repeat.match, "root_parent_is_placeholder", False)
    before = snapshot_of(pipe)
    with pytest.raises(IncidentBuilderError, match="contradict the graph|inconsistent"):
        pipe.builder.process(pipe.graph, scan(9, 1)[0], EngineResult((), (repeat,)))
    assert snapshot_of(pipe)[4] == before[4]


# ================================================================== optional suppression recorder
def storm_pipe(shipped, records: int):
    return threshold_pipe(shipped, limits=IncidentLimits(max_suppression_records=records))


def test_recording_is_off_by_default_and_keeps_no_state(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(*scan(2, 5))
    assert pipe.builder.drain_suppression_records() == () and dict(pipe.builder.retained_sizes())["occurrence_records"] == 0


def test_an_occurrence_names_the_first_frozen_version_that_contains_it(shipped):
    pipe = storm_pipe(shipped, 100)
    pipe.feed(*scan(2, 3))
    assert pipe.builder.drain_suppression_records() == ()                      # merged but not frozen: no version yet
    (v1,) = pipe.builder.flush()
    records = pipe.builder.drain_suppression_records()
    assert [r.disposition for r in records] == ["merged"] * 3
    assert {(r.incident_id, r.incident_version) for r in records} == {(v1.incident_id, 1)}
    assert len({r.occurrence_id for r in records}) == 3 and all(r.suppression_key == ("NX-LIN-002", f"{LIN}:scan") for r in records)
    pipe.builder.ack(v1)
    pipe.feed(*scan(3, 2))
    pipe.builder.flush()                                                       # v2
    later = pipe.builder.drain_suppression_records()
    assert [(r.disposition, r.incident_version) for r in later] == [("merged", 2)] * 2


def test_an_occurrence_is_recorded_once(shipped):
    pipe = storm_pipe(shipped, 100)
    pipe.feed(*scan(2, 1))
    repeat = pipe.results[-1].suppressed[0]
    pipe.builder.process(pipe.graph, scan(9, 1)[0], EngineResult((), (repeat,)))      # the same occurrence again
    pipe.builder.flush()
    assert len(pipe.builder.drain_suppression_records()) == 1


def test_a_rejected_occurrence_has_no_incident_and_a_reason(shipped):
    pipe = threshold_pipe(shipped, strict=False, limits=IncidentLimits(max_suppression_records=10))
    event = scan(2, 1)[0]
    pipe.graph.apply(event)
    (bad,) = pipe.engine.evaluate(pipe.graph, event).suppressed
    object.__setattr__(bad.match, "distinct_count", 1)                         # tampered before the builder consumes it
    pipe.builder.process(pipe.graph, event, EngineResult((), (bad,)))
    (record,) = pipe.builder.drain_suppression_records()
    assert (record.disposition, record.incident_id, record.incident_version) == ("rejected", None, None)
    assert record.reason and pipe.builder.stats().matches_unrepresentable == 1


def test_the_recorder_is_bounded_and_reports_its_losses(shipped):
    pipe = storm_pipe(shipped, 3)
    pipe.feed(*scan(2, 10))
    sizes = pipe.builder.retained_sizes()
    assert sizes["occurrence_records"] == 3 and pipe.builder.stats().suppression_records_lost == 7
    pipe.builder.flush()
    assert len(pipe.builder.drain_suppression_records()) == 3
    assert pipe.builder.stats().repeats_merged == 10                           # aggregation is independent of recording


def test_a_promoted_orphan_is_recorded_with_its_incident(shipped):
    pipe = orphan_pipe(shipped, limits=IncidentLimits(max_suppression_records=10))
    pipe.feed(*scan(2, 1))
    (v,) = pipe.builder.flush()
    (record,) = pipe.builder.drain_suppression_records()
    assert (record.disposition, record.incident_id, record.incident_version) == ("promoted", v.incident_id, 1)


# ================================================================== model-based interleavings (seeded)
def random_stream(rng, scans: int = 3) -> list:
    """sh with scan processes, family starts, dense bursts (fresh hits and repeats), late bursts and long gaps."""
    events = [sh_start(0.0)]
    t = 1.0
    started: list[str] = []
    for i in range(scans):
        name = f"scan{i}"
        events.append(lin("process_start", name, t, parent="sh", binary=PY))
        started.append(name)
        t += 0.1
    for _ in range(rng.randint(8, 30)):
        kind = rng.choice(["fam", "fam", "burst", "burst", "late_burst", "gap", "l1"])
        if kind == "fam":
            i = rng.randint(1, 6)
            events.append(fam(i, f"f{rng.randint(1, 4)}-{i}-{len(events)}", t))
            t += 0.2
        elif kind == "burst":
            events += scan(t, 15, proc=rng.choice(started), step=0.1)
            t += 1.6
        elif kind == "late_burst":
            events += scan(max(0.2, t - rng.choice([2, 20, 80])), rng.choice([2, 15]), proc=rng.choice(started), step=0.01)
        elif kind == "gap":
            t += rng.choice([1, 60, 130, 500])
        else:
            events += l1(t)
            t += 5
    return events


def run_interleaving(shipped, seed: int) -> dict:
    """Drive one builder through a random stream with random flush/ack/duplicate-ack steps and assert the protocol
    invariants after every step. Returns counters for the campaign summary."""
    import json
    import random
    rng = random.Random(seed)
    strict = rng.random() < 0.5
    limits = IncidentLimits(max_incidents=rng.choice([2, 64]), max_rule_matches=rng.choice([1, 2, 16]),
                            close_grace_seconds=1, idle_close_seconds=5,
                            max_suppression_records=rng.choice([0, 8]))
    pipe = Pipe(shipped, strict=strict, limits=limits)
    seen: dict[tuple[str, int], bytes] = {}
    last_version: dict[str, int] = {}
    closed: set[str] = set()
    released: set[str] = set()
    outstanding: dict[str, object] = {}
    summary = {"events": 0, "refused": 0, "versions": 0}
    for event in random_stream(rng):
        pipe.graph.apply(event)
        result = pipe.engine.evaluate(pipe.graph, event)
        before = snapshot_of(pipe)
        try:
            pipe.builder.process(pipe.graph, event, result)
        except IncidentBuilderError:
            summary["refused"] += 1
            after = snapshot_of(pipe)
            assert strict and after[0] == before[0] and after[4] == before[4] and after[1] == before[1], "refusal changed state"
        summary["events"] += 1
        sizes, bounds = pipe.builder.retained_sizes(), pipe.builder.retained_bounds()
        assert all(sizes[k] <= bounds[k] for k in sizes), (dict(sizes), dict(bounds))
        assert len(pipe.builder.incident_ids()) <= limits.max_incidents
        if rng.random() < 0.35:
            frozen = pipe.builder.flush()
            ids = [p.incident_id for p in frozen]
            assert len(ids) == len(set(ids)), "two pending versions of one incident"
            for p in frozen:
                assert p.incident_id not in released, "a released incident came back"
                key = (p.incident_id, p.version)
                assert seen.setdefault(key, p.document) == p.document, "one (id, version) named two documents"
                doc = p.to_dict()
                check(doc)
                assert len(doc["rule_matches"]) <= limits.max_rule_matches and len(doc["related_incident_ids"]) <= 1
                assert p.incident_id not in doc["related_incident_ids"]
                bound = {e for m in doc["rule_matches"] for e in m["bindings"].values()}
                assert {e["event_id"] for e in doc["evidence"] if e["role"] == "matched"} == bound
                assert p.version > last_version.get(p.incident_id, 0), "versions must increase past the last acknowledged one"
                if p.incident_id in closed:
                    assert p.status == "closed", "a closed incident reopened"
                if p.status == "closed":
                    closed.add(p.incident_id)
                summary["versions"] += 1
                outstanding[p.incident_id] = p
            for p in frozen:
                if rng.random() < 0.6:
                    pipe.builder.ack(p)
                    last_version[p.incident_id] = max(last_version.get(p.incident_id, 0), p.version)
                    outstanding.pop(p.incident_id, None)
                    gone = p.incident_id not in pipe.builder.incident_ids()
                    if rng.random() < 0.3:
                        if gone:                                             # A4a: an ack for a released incident is refused
                            with pytest.raises(IncidentBuilderError):
                                pipe.builder.ack(p)
                        else:
                            pipe.builder.ack(p)                              # a duplicate ack is a no-op
                    if gone:
                        released.add(p.incident_id)
                    pipe.builder.drain_suppression_records()
    for _ in range(6):                                                       # drain: everything acknowledged, all released
        for p in pipe.builder.flush():
            check(p.to_dict())
            assert seen.setdefault((p.incident_id, p.version), p.document) == p.document
            pipe.builder.ack(p)
    summary["stats"] = dataclasses.asdict(pipe.builder.stats())
    return summary


@pytest.mark.parametrize("seed", range(12))     # the larger seeded campaign runs from the private QA script
def test_random_interleavings_keep_every_protocol_invariant(shipped, seed):
    run_interleaving(shipped, seed)


# ================================================================== fault injection and admission
def two_fresh(pipe: Pipe):
    """Two fresh matches of one root, evaluated one after the other, to be processed in ONE call."""
    matches = []
    for i, t in ((1, 1.0), (2, 2.0)):
        event = fam(i, f"f{i}", t)
        pipe.graph.apply(event)
        (match,) = pipe.engine.evaluate(pipe.graph, event).matches
        matches.append(match)
    return event, tuple(matches)


def test_a_failure_inside_the_second_item_of_a_call_leaves_nothing_behind(shipped, monkeypatch):
    pipe = Pipe(shipped)
    pipe.feed(sh_start())
    before = snapshot_of(pipe)
    event, matches = two_fresh(pipe)
    real, calls = IncidentBuilder._build, []

    def flaky(self, snap):
        calls.append(1)
        if len(calls) == 2:                       # the merge of the second match fails after the first one was staged
            raise IncidentBuilderError("injected build failure")
        return real(self, snap)
    monkeypatch.setattr(IncidentBuilder, "_build", flaky)
    with pytest.raises(IncidentBuilderError, match="injected"):
        pipe.builder.process(pipe.graph, event, EngineResult(matches, ()))
    monkeypatch.undo()
    after = snapshot_of(pipe)
    assert after[0] == before[0] and after[1] == before[1] and after[4:] == before[4:]
    pipe.builder.process(pipe.graph, event, EngineResult(matches, ()))            # the same result succeeds afterwards
    assert len(pipe.builder.incident_ids()) == 1 and pipe.builder.stats().merges_fresh == 1


def test_a_failing_id_factory_commits_nothing_even_after_staged_merges(shipped):
    def broken(detected):
        raise RuntimeError("no id")
    pipe = Pipe(shipped, id_factory=broken)
    event, matches = two_fresh(pipe)
    with pytest.raises(RuntimeError):
        pipe.builder.process(pipe.graph, event, EngineResult(matches, ()))
    assert pipe.builder.incident_ids() == () and pipe.builder.stats() == BuilderStats()
    assert dict(pipe.builder._keys) == {} and dict(pipe.builder._by_root) == {}


def test_an_unpublishable_repeat_event_is_refused_at_admission_so_no_rebuild_can_fail(shipped):
    for strict in (True, False):
        pipe = threshold_pipe(shipped, strict=strict)
        event = scan(2, 1)[0]
        pipe.graph.apply(event)
        (repeat,) = pipe.engine.evaluate(pipe.graph, event).suppressed
        step, trigger = next((k, e) for k, e in repeat.events.items() if e.event_id == repeat.trigger_event_id)
        tainted = trigger.model_copy(update={"attributes": {"x": float("nan")}})
        inner = dataclasses.replace(repeat.match, events={**repeat.match.events, step: tainted})
        bad = SuppressedMatch(rule=repeat.rule, root_process_instance_id=repeat.root_process_instance_id,
                              matched_at=repeat.matched_at, trigger_event_id=repeat.trigger_event_id,
                              bindings=dict(repeat.bindings), events={**repeat.events, step: tainted}, match=inner)
        before = snapshot_of(pipe)
        if strict:
            with pytest.raises(IncidentBuilderError, match="published faithfully"):
                pipe.builder.process(pipe.graph, event, EngineResult((), (bad,)))
        else:
            pipe.builder.process(pipe.graph, event, EngineResult((), (bad,)))
            assert pipe.builder.stats().matches_unserializable == 1
        assert snapshot_of(pipe)[4] == before[4]
        assert len(docs(pipe)) == 1 and pipe.builder.stats().build_errors == 0       # the next freeze cannot fail


def test_a_repeat_event_that_violates_the_event_schema_is_refused_at_admission(shipped):
    pipe = threshold_pipe(shipped)
    event = scan(2, 1)[0]
    pipe.graph.apply(event)
    (repeat,) = pipe.engine.evaluate(pipe.graph, event).suppressed
    step, trigger = next((k, e) for k, e in repeat.events.items() if e.event_id == repeat.trigger_event_id)
    renamed = trigger.model_copy(update={"event_id": "not a valid id"})
    inner = dataclasses.replace(repeat.match, bindings={**repeat.match.bindings, step: renamed.event_id},
                                events={**repeat.match.events, step: renamed}, trigger_event_id=renamed.event_id)
    bad = SuppressedMatch(rule=repeat.rule, root_process_instance_id=repeat.root_process_instance_id,
                          matched_at=repeat.matched_at, trigger_event_id=renamed.event_id,
                          bindings={**repeat.bindings, step: renamed.event_id}, events={**repeat.events, step: renamed}, match=inner)
    with pytest.raises(IncidentBuilderError, match="host_event.schema.json|cannot be represented"):
        pipe.builder.process(pipe.graph, event, EngineResult((), (bad,)))


def test_evidence_for_a_foreign_endpoint_is_refused_for_a_repeat(shipped):
    pipe = threshold_pipe(shipped)
    event = scan(2, 1)[0]
    pipe.graph.apply(event)
    (repeat,) = pipe.engine.evaluate(pipe.graph, event).suppressed
    step, trigger = next((k, e) for k, e in repeat.events.items() if e.event_id == repeat.trigger_event_id)
    foreign = trigger.model_copy(update={"endpoint_id": "someone-else"})
    inner = dataclasses.replace(repeat.match, events={**repeat.match.events, step: foreign})
    bad = SuppressedMatch(rule=repeat.rule, root_process_instance_id=repeat.root_process_instance_id,
                          matched_at=repeat.matched_at, trigger_event_id=repeat.trigger_event_id,
                          bindings=dict(repeat.bindings), events={**repeat.events, step: foreign}, match=inner)
    with pytest.raises(IncidentBuilderError, match="someone-else|cannot be represented"):
        pipe.builder.process(pipe.graph, event, EngineResult((), (bad,)))


def test_an_orphan_at_capacity_is_dropped_without_a_build_and_recorded(shipped, monkeypatch):
    limits = IncidentLimits(max_incidents=1, max_suppression_records=10)
    pipe = orphan_pipe(shipped, strict=False, limits=limits)
    pipe.feed(*l1())                                                          # another root's incident fills the only slot
    assert len(pipe.builder.incident_ids()) == 1
    builds = []
    real = IncidentBuilder._build
    monkeypatch.setattr(IncidentBuilder, "_build", lambda self, snap: builds.append(1) or real(self, snap))
    pipe.feed(*scan(2, 3, step=0.01))                                         # three orphans, no room
    assert not builds and pipe.builder.stats().matches_dropped_capacity == 3
    assert [r.disposition for r in pipe.builder.drain_suppression_records()] == ["dropped_capacity"] * 3
    strict = orphan_pipe(shipped, limits=IncidentLimits(max_incidents=1))
    strict.feed(*l1())
    with pytest.raises(IncidentBuilderError, match="refused"):
        strict.feed(*scan(2, 1))


# ================================================================== threshold counting capacity (Omar's O-N1 follow-up)
def _forged_threshold(pipe: Pipe, count: int, *, as_repeat: bool):
    """The 15-hit threshold match (or a repeat of it) with ``distinct_count`` rewritten to ``count``, and the event
    that carries it. The hits are real; only the claim is false."""
    event = scan(9, 1)[0] if as_repeat else scan(1, 15)[-1]
    pipe.graph.apply(event)
    result = pipe.engine.evaluate(pipe.graph, event)
    if as_repeat:
        (real,) = result.suppressed
        inner = dataclasses.replace(real.match, distinct_count=count)
        forged = SuppressedMatch(rule=real.rule, root_process_instance_id=real.root_process_instance_id,
                                 matched_at=real.matched_at, trigger_event_id=real.trigger_event_id,
                                 bindings=dict(real.bindings), events=dict(real.events), match=inner)
        return event, EngineResult((), (forged,))
    (real,) = result.matches
    return event, EngineResult((dataclasses.replace(real, distinct_count=count),), ())


@pytest.mark.parametrize("as_repeat", [False, True], ids=["fresh", "suppressed"])
@pytest.mark.parametrize("claimed", [9999, 30], ids=["above-max-values-per-key", "unexplained-missing-witnesses"])
@pytest.mark.parametrize("strict", [True, False], ids=["strict", "non-strict"])
def test_an_impossible_threshold_count_is_refused_at_consumption(shipped, strict, claimed, as_repeat):
    """15 real hits cannot claim 9999 distinct values (the engine holds at most max_values_per_key = 32 per key), nor 30
    (within that limit, but the 200-binding cap does not explain 15 missing witnesses). Nothing is retained."""
    pipe = Pipe(shipped, strict=strict)
    pipe.feed(sh_start(), lin("process_start", "scan", 0.5, parent="sh", binary=PY), *scan(1, 14 if not as_repeat else 15))
    before = snapshot_of(pipe)
    event, result = _forged_threshold(pipe, claimed, as_repeat=as_repeat)
    if strict:
        with pytest.raises(IncidentBuilderError, match="distinct_count"):
            pipe.builder.process(pipe.graph, event, result)
    else:
        pipe.builder.process(pipe.graph, event, result)
        assert pipe.builder.stats().matches_unrepresentable == 1
    after = snapshot_of(pipe)
    if as_repeat:
        assert after[0] == before[0] and after[4] == before[4]       # the owner is exactly as it was
    else:
        assert after[0] == before[0] == () and not pipe.builder.flush()


def test_a_threshold_match_with_genuinely_truncated_witnesses_is_still_accepted(shipped):
    """With max_threshold_bindings = 16 a window of 30 values binds 16 hits: the count exceeds the distinct values shown,
    and the cap explains it. Fresh match and every repeat are consumed; the same match fails against a larger cap."""
    pipe = Pipe(shipped, engine_limits=EngineLimits(max_threshold_bindings=16))
    pipe.feed(sh_start(), lin("process_start", "scan", 0.5, parent="sh", binary=PY), *scan(1, 30, step=0.01))
    truncated = [m for r in pipe.results for m in [*r.matches, *[s.match for s in r.suppressed]]
                 if len(m.bindings) == 16 and m.distinct_count > len({e.network.dst_port for e in m.events.values()})]
    assert truncated, "the scenario must produce truncated matches"
    for match in truncated:
        check_match_consistency(match, pipe.engine.limits)
        with pytest.raises(ValueError, match="max_threshold_bindings"):
            check_match_consistency(match, EngineLimits())               # a 200 cap would not have cut at 16
    stats = pipe.builder.stats()
    assert stats.matches_unrepresentable == 0 and len(pipe.builder.incident_ids()) == 1
    assert stats.repeats_merged + stats.repeats_duplicate > 0
    (doc,) = docs(pipe)
    assert len(matched_ids(doc)) == 15            # the fresh match's hits; repeat hits are context


def test_check_match_consistency_without_limits_stays_engine_independent(shipped):
    pipe = threshold_pipe(shipped)
    real = pipe.matches()[0]
    forged = dataclasses.replace(real, distinct_count=9999)
    check_match_consistency(forged)                                     # structurally fine: no limits, no capacity claim
    with pytest.raises(ValueError, match="max_values_per_key"):
        check_match_consistency(forged, pipe.engine.limits)


# ================================================================== PR #25 follow-up: generations, recorder, identity, cache
def _two_generations(shipped, **limits):
    """Root ``sh`` with two generations: f1 starts the first, f2 does not fit (max_rule_matches=1) and rolls over."""
    pipe = Pipe(shipped, limits=IncidentLimits(max_rule_matches=1, **limits))
    pipe.feed(sh_start(), fam(1, "f1", 1), fam(2, "f2", 2))
    first, second = pipe.builder.incident_ids()
    return pipe, first, second


def test_rollover_makes_the_predecessor_sticky_closing_and_its_keys_cannot_extend_it(shipped):
    pipe = Pipe(shipped, limits=IncidentLimits(max_rule_matches=1))
    pipe.feed(sh_start(), fam(1, "f1", 1))
    (pending,) = pipe.builder.flush()                       # an open v1 is frozen and not yet acknowledged
    pipe.feed(fam(2, "f2", 2))                              # rollover
    first, second = pipe.builder.incident_ids()
    state = pipe.builder._incidents[first]
    close_at = state.close_at
    assert state.closing and not pipe.builder._incidents[second].closing
    assert {p.incident_id: p for p in pipe.builder.flush()}[first] is pending       # a frozen version is never rebuilt
    pipe.feed(fam(1, "f1b", 60))                            # a repeat of the predecessor's own key (NX-LIN-101, sh)
    assert state.close_at == close_at                       # the superseded window is not extended
    assert pipe.builder.stats().late_additions == 1 and pipe.builder.stats().repeats_merged == 1
    pipe.builder.ack(pending)
    assert first in pipe.builder.incident_ids()             # the late addition keeps it: it is not released yet
    (late,) = [p for p in pipe.builder.flush() if p.incident_id == first]
    doc = late.to_dict()
    assert (late.version, late.status) == (2, "closed")     # a later closed version: never reopened
    assert any(e["event"]["process_instance_id"].endswith(":f1b") for e in doc["evidence"])


@pytest.mark.parametrize("strict", [True, False], ids=["strict", "non-strict"])
def test_a_refused_rollover_leaves_the_predecessor_untouched(shipped, strict):
    pipe = Pipe(shipped, strict=strict, limits=IncidentLimits(max_incidents=1, max_rule_matches=1))
    pipe.feed(sh_start(), fam(1, "f1", 1))
    (first,) = pipe.builder.incident_ids()
    before = snapshot_of(pipe)
    if strict:
        with pytest.raises(IncidentBuilderError, match="refused"):
            pipe.feed(fam(2, "f2", 2))
    else:
        pipe.feed(fam(2, "f2", 2))
        assert pipe.builder.stats().matches_dropped_capacity == 1
    after = snapshot_of(pipe)
    assert not pipe.builder._incidents[first].closing
    assert (after[0], after[4], after[5], after[6]) == (before[0], before[4], before[5], before[6])


def test_a_late_detection_after_a_rollover_joins_the_newest_generation_only(shipped):
    pipe, first, second = _two_generations(shipped)
    frozen = {p.incident_id: p for p in pipe.builder.flush()}
    pipe.feed(fam(3, "f3", 1.5))                            # event time before the second generation began
    ids = pipe.builder.incident_ids()
    assert len(ids) == 3 and ids[:2] == (first, second)
    third = ids[2]
    assert pipe.builder._incidents[third].related == (second,)      # the immediate generation, never an older one
    assert pipe.builder._by_root[SH] == third
    assert len(pipe.builder._incidents[first].snapshot.matches) == 1
    assert {p.incident_id: p for p in pipe.builder.flush()}[first] is frozen[first]    # unchanged pending


def test_acknowledging_older_generations_last_does_not_regress_the_predecessor(shipped):
    pipe, first, second = _two_generations(shipped)
    pipe.feed(lin("process_start", "other", 400, binary=PY))      # watermark: every window is over
    frozen = {p.incident_id: p for p in pipe.builder.flush()}
    assert {p.status for p in frozen.values()} == {"closed"}
    pipe.builder.ack(frozen[second])                               # the newest generation first
    pipe.builder.ack(frozen[first])                                # then the older one
    assert pipe.builder._released_by_root[SH] == second
    pipe.feed(fam(3, "f3", 500))
    (third,) = pipe.builder.incident_ids()
    assert pipe.builder._incidents[third].related == (second,)


def test_a_forgotten_newer_generation_is_not_replaced_by_an_older_predecessor(shipped):
    """With one remembered tombstone, releasing the newest generation and then the older one forgets the newest: the
    older one is not its successor's predecessor, so the new incident names none (no speculation)."""
    pipe, first, second = _two_generations(shipped, remembered_ids=1)
    pipe.feed(lin("process_start", "other", 400, binary=PY))
    frozen = {p.incident_id: p for p in pipe.builder.flush()}
    pipe.builder.ack(frozen[second])
    pipe.builder.ack(frozen[first])
    assert pipe.builder._released_by_root == {}
    pipe.feed(fam(3, "f3", 500))
    (third,) = pipe.builder.incident_ids()
    assert pipe.builder._incidents[third].related == ()


def test_recorder_state_waiting_for_a_version_never_outgrows_the_buffer(shipped):
    pipe = threshold_pipe(shipped, limits=IncidentLimits(max_suppression_records=3))
    for r in range(40):                                            # a long repeat storm, never flushed
        pipe.feed(*scan(2 + r, 30, step=0.03))
    sizes, bounds = pipe.builder.retained_sizes(), pipe.builder.retained_bounds()
    assert all(sizes[k] <= bounds[k] for k in sizes)
    assert sizes["occurrences_waiting"] <= 3 and sizes["occurrence_records"] == 3
    assert pipe.builder.stats().suppression_records_lost > 0
    pipe.builder.flush()
    assert dict(pipe.builder.retained_sizes())["occurrences_waiting"] == 0
    off = threshold_pipe(shipped)                                  # default: nothing recorded, nothing kept
    off.feed(*scan(2, 30, step=0.03))
    assert dict(off.builder.retained_sizes())["occurrences_waiting"] == 0
    assert dict(off.builder.retained_sizes())["occurrence_event_ids"] == 0


def test_a_record_states_what_its_version_holds_not_just_that_one_was_frozen(shipped):
    pipe = threshold_pipe(shipped, limits=IncidentLimits(max_suppression_records=1000))
    for r in range(8):                                             # far more repeat events than an incident holds
        pipe.feed(*scan(2 + r, 30, step=0.03))
    (version,) = pipe.builder.flush()
    published = {e["event_id"] for e in version.to_dict()["evidence"]}
    by_trigger = {s.trigger_event_id: s for r in pipe.results for s in r.suppressed}
    records = pipe.builder.drain_suppression_records()
    assert len(records) == len(by_trigger) and {r.incident_version for r in records} == {1}
    for record in records:
        bound = {e.event_id for e in by_trigger[record.trigger_event_id].events.values()}
        present = len(bound & published)
        expected = "complete" if present == len(bound) else "partial" if present else "none"
        assert record.evidence == expected and isinstance(record.already_represented, bool)
    assert {r.evidence for r in records} >= {"complete"} and {r.evidence for r in records} & {"partial", "none"}


def _repeat_with_a_foreign_event(pipe: Pipe):
    """The next real repeat of the threshold, and a copy of it in which one bound event is not the graph's event."""
    event = scan(9, 1)[0]
    pipe.graph.apply(event)
    (real,) = pipe.engine.evaluate(pipe.graph, event).suppressed
    step = next(k for k, e in real.events.items() if e.event_id == event.event_id)
    liar = event.model_copy(update={"user": "mallory"})
    inner = dataclasses.replace(real.match, events={**real.match.events, step: liar})
    forged = SuppressedMatch(rule=real.rule, root_process_instance_id=real.root_process_instance_id,
                             matched_at=real.matched_at, trigger_event_id=real.trigger_event_id,
                             bindings=dict(real.bindings), events={**real.events, step: liar}, match=inner)
    return event, real, forged


def test_records_without_an_incident_claim_no_evidence(shipped):
    pipe = threshold_pipe(shipped, strict=False, limits=IncidentLimits(max_suppression_records=10))
    event, _, forged = _repeat_with_a_foreign_event(pipe)
    pipe.builder.process(pipe.graph, event, EngineResult((), (forged,)))
    (record,) = pipe.builder.drain_suppression_records()
    assert record.disposition == "rejected"
    assert (record.incident_id, record.incident_version, record.evidence, record.already_represented) == (None, None, None, None)


@pytest.mark.parametrize("strict", [True, False], ids=["strict", "non-strict"])
def test_a_repeat_event_that_differs_from_the_graphs_copy_is_refused(shipped, strict):
    """O-N2 for suppressed matches: the bound event a repeat supplies must be the event the graph holds."""
    pipe = threshold_pipe(shipped, strict=strict)
    event, real, forged = _repeat_with_a_foreign_event(pipe)
    before = snapshot_of(pipe)
    if strict:
        with pytest.raises(IncidentBuilderError, match="one event id is one event"):
            pipe.builder.process(pipe.graph, event, EngineResult((), (forged,)))
    else:
        pipe.builder.process(pipe.graph, event, EngineResult((), (forged,)))
        assert pipe.builder.stats().matches_unrepresentable == 1
    assert snapshot_of(pipe)[0] == before[0] and snapshot_of(pipe)[4] == before[4]
    pipe.builder.process(pipe.graph, event, EngineResult((), (real,)))          # negative control: the honest repeat merges
    assert pipe.builder.stats().repeats_merged == 1


@pytest.mark.parametrize("strict", [True, False], ids=["strict", "non-strict"])
def test_a_process_a_repeat_adds_that_cannot_be_published_is_refused_at_admission(shipped, strict):
    pipe = Pipe(shipped, strict=strict)
    pipe.feed(sh_start(), fam(1, "f1", 1))
    event = fam(1, "f1b", 2)                                     # a repeat of NX-LIN-101: a new bound process
    pipe.graph.apply(event)
    pipe.graph.get(f"{LIN}:f1b").command_line = "bad\ud800"       # a node value no UTF-8 JSON document can carry
    result = pipe.engine.evaluate(pipe.graph, event)
    assert result.suppressed
    before = snapshot_of(pipe)
    if strict:
        with pytest.raises(IncidentBuilderError, match="cannot be published"):
            pipe.builder.process(pipe.graph, event, result)
    else:
        pipe.builder.process(pipe.graph, event, result)
        assert pipe.builder.stats().matches_unserializable == 1
    assert snapshot_of(pipe)[0] == before[0] and snapshot_of(pipe)[4] == before[4]
    assert len(pipe.builder.flush()) == 1 and pipe.builder.stats().build_errors == 0   # a later rebuild has nothing to fail on


def test_the_schema_cache_keeps_digests_not_events_and_is_bounded(shipped):
    pipe = threshold_pipe(shipped)
    for r in range(4):
        pipe.feed(*scan(2 + r, 30, step=0.03))
    cache = pipe.builder._schema_ok
    assert 0 < len(cache) <= dict(pipe.builder.retained_bounds())["schema_cache"]
    assert all(isinstance(k, bytes) and len(k) == 32 for k in cache)       # SHA-256 digests: no event content is kept
    assert dict(pipe.builder.retained_sizes())["schema_cache"] == len(cache)
    other = threshold_pipe(shipped)
    assert other.builder._schema_ok is not cache or other.builder is pipe.builder    # per builder, not process-wide


# ================================================================== B1: closure, acknowledgement and release are separate
def normalized(latest: dict[str, dict]) -> list[dict]:
    """The final semantic content of every incident, without ids, version numbers or timestamps."""
    index = {incident_id: n for n, incident_id in enumerate(latest)}
    out = []
    for doc in latest.values():
        process_of = {e["event_id"]: e["event"]["process_instance_id"] for e in doc["evidence"]}
        out.append({
            "related": [index[r] for r in doc["related_incident_ids"]],
            "matches": sorted((m["rule_id"], tuple(sorted(process_of[b] for b in m["bindings"].values())))
                              for m in doc["rule_matches"]),
            "roles": sorted({(e["event"]["process_instance_id"], e["role"]) for e in doc["evidence"]}),
            "response": doc["local_response"],
        })
    return out


def run_schedule(shipped, events, *, ack_each: bool, **builder):
    pipe = Pipe(shipped, **builder)
    latest: dict[str, dict] = {}

    def flush():
        for pending in pipe.builder.flush():
            latest[pending.incident_id] = pending.to_dict()
            pipe.builder.ack(pending)

    for event in events:
        pipe.feed(event)
        if ack_each:
            flush()
    for _ in range(3):
        flush()
    return pipe, normalized(latest)


def forced_rollover_events():
    """B1 reproduction 2: max_rule_matches=1. The L2 story p1 is the predecessor's match; one scanner rolls it over; the
    L2 story p2 then repeats the key (NX-LIN-003, sh) inside the predecessor's window."""
    return [sh_start(), *lab("p1", 1), lin("process_start", "scan", 10, parent="sh", binary=PY), *scan(10.0, 15, step=0.2),
            *lab("p2", 30), lin("file_access", "sh", 600, binary=BASH)]


def default_capacity_events():
    """B1 reproduction 1: default limits. One L2 match plus 13 scanner matches bind 197 events; the 14th would make 212 > 200
    and rolls over. Then p2 repeats (NX-LIN-003, sh) at 80 s."""
    events = [sh_start(), *lab("p1", 1)]
    for i in range(16):
        name, t = f"scan{i}", 2.0 + 3 * i
        events += [lin("process_start", name, t, parent="sh", binary=PY), *scan(t + 0.1, 15, proc=name, step=0.1)]
    return [*events, *lab("p2", 80), lin("file_access", "sh", 600, binary=BASH)]


@pytest.mark.parametrize("events,limits,p2_role", [
    (forced_rollover_events, IncidentLimits(max_rule_matches=1), "context"),
    (default_capacity_events, IncidentLimits(), None),
], ids=["forced-rule-match-capacity", "default-evidence-capacity"])
def test_an_in_order_repeat_after_a_rollover_does_not_depend_on_the_ack_schedule(shipped, events, limits, p2_role):
    every, end = (run_schedule(shipped, events(), ack_each=flag, limits=limits) for flag in (True, False))
    assert every[0].builder.stats().merges_overflowed == end[0].builder.stats().merges_overflowed == 1
    assert every[1] == end[1]                                                 # roles, bindings, response candidates
    content = every[1]
    assert len(content) == 2 and content[1]["related"] == [0]                 # no third incident: p2 was not promoted
    assert all(role != "matched" for process, role in content[0]["roles"] + content[1]["roles"] if process.endswith(":p2"))
    if p2_role:
        assert (f"{LIN}:p2", p2_role) in content[0]["roles"]                  # a further closed version of the predecessor
    assert every[0].builder.stats().repeats_orphaned == end[0].builder.stats().repeats_orphaned == 0


def test_a_rollover_closed_predecessor_keeps_its_keys_after_its_closed_version_is_acknowledged(shipped):
    pipe = Pipe(shipped, limits=IncidentLimits(max_rule_matches=1))
    pipe.feed(sh_start(), *lab("p1", 1), lin("process_start", "scan", 10, parent="sh", binary=PY), *scan(10.0, 15, step=0.2))
    frozen = {p.incident_id: p for p in pipe.builder.flush()}
    first, second = pipe.builder.incident_ids()
    assert frozen[first].status == "closed" and frozen[second].status == "open"
    for pending in frozen.values():
        pipe.builder.ack(pending)
    assert pipe.builder.incident_ids() == (first, second)                     # acknowledged and clean, but not due: retained
    assert pipe.builder.flush() == ()                                         # nothing to publish, nothing released yet
    assert pipe.builder.stats().incidents_released == 0
    assert any(owner == first for owner in pipe.builder._keys.values())       # it still owns its suppression keys
    close_at = pipe.builder._incidents[first].close_at
    pipe.feed(*lab("p2", 30))                                                 # an in-order repeat inside the original window
    stats = pipe.builder.stats()
    assert (stats.repeats_merged, stats.repeats_orphaned, stats.orphans_promoted) == (1, 0, 0)
    (late,) = pipe.builder.flush()
    assert (late.incident_id, late.version, late.status) == (first, 2, "closed")   # a further closed version, v1 untouched
    assert frozen[first].version == 1 and any(e["role"] == "context" for e in late.to_dict()["evidence"])
    assert pipe.builder._incidents[first].close_at == close_at                # the original window is never extended


@pytest.mark.parametrize("live", [False, True], ids=["event-time", "idle-clock"])
def test_a_retained_predecessor_is_released_when_due_without_another_version_or_ack(shipped, live):
    now = [NOW + timedelta(seconds=40)]
    pipe = Pipe(shipped, limits=IncidentLimits(max_rule_matches=1), **({"clock": lambda: now[0]} if live else {}))
    pipe.feed(sh_start(), *lab("p1", 1), lin("process_start", "scan", 10, parent="sh", binary=PY), *scan(10.0, 15, step=0.2))
    for pending in pipe.builder.flush():
        pipe.builder.ack(pending)
    first, second = pipe.builder.incident_ids()
    close_at = pipe.builder._incidents[first].close_at
    pipe.feed(lin("file_access", "sh", 60, binary=BASH))                      # still inside the window: not due
    assert pipe.builder.flush() == () and first in pipe.builder.incident_ids()
    if live:
        now[0] = close_at + timedelta(seconds=61)                             # quiet host: only the clock moved
    else:
        pipe.feed(lin("file_access", "sh", 200, binary=BASH))                 # replay: the watermark passes close_at + grace
    pipe.builder.flush()
    assert first not in pipe.builder.incident_ids()                           # released by the sweep, no ack needed
    assert pipe.builder.stats().incidents_released >= 1
    sizes, bounds = pipe.builder.retained_sizes(), pipe.builder.retained_bounds()
    assert all(sizes[k] <= bounds[k] for k in sizes)
    assert sizes["suppression_keys"] <= bounds["suppression_keys"] and first not in pipe.builder._keys.values()


def test_a_naturally_closed_incident_is_still_released_by_its_acknowledgement(shipped):
    pipe = threshold_pipe(shipped)
    pipe.feed(lin("file_access", "scan", 400, parent="sh", binary=PY))
    (v,) = pipe.builder.flush()
    pipe.builder.ack(v)
    assert pipe.builder.incident_ids() == () and pipe.builder.stats().incidents_released == 1


# ================================================================== N5: an orphan's root is checked against the graph before promotion
def forged_root_repeat(pipe: Pipe, root: str) -> tuple[SuppressedMatch, object]:
    event = scan(2, 1)[0]
    pipe.graph.apply(event)
    (repeat,) = pipe.engine.evaluate(pipe.graph, event).suppressed
    inner = dataclasses.replace(repeat.match, root_process_instance_id=root)
    forged = SuppressedMatch(rule=repeat.rule, root_process_instance_id=root, matched_at=repeat.matched_at,
                             trigger_event_id=repeat.trigger_event_id, bindings=dict(repeat.bindings),
                             events=dict(repeat.events), match=inner)
    return forged, event


@pytest.mark.parametrize("strict", [True, False])
def test_an_orphan_whose_root_is_not_on_the_ancestry_of_its_bound_process_is_refused(shipped, strict):
    pipe = orphan_pipe(shipped, strict=strict)
    pipe.graph.apply(lin("process_start", "other", 1.5, parent="sh", binary=PY))      # a known, unrelated process
    forged, event = forged_root_repeat(pipe, f"{LIN}:other")
    if strict:
        with pytest.raises(IncidentBuilderError, match="permitted ancestry"):
            pipe.builder.process(pipe.graph, event, EngineResult((), (forged,)))
    else:
        pipe.builder.process(pipe.graph, event, EngineResult((), (forged,)))
        assert pipe.builder.stats().matches_unrepresentable == 1
    stats = pipe.builder.stats()
    assert pipe.builder.incident_ids() == () and (stats.orphans_promoted, stats.repeats_orphaned) == (0, 0)


def test_an_orphan_with_the_engines_own_root_is_still_promoted_and_not_rerooted(shipped):
    pipe = orphan_pipe(shipped)
    pipe.feed(*scan(2, 1))
    (doc,) = docs(pipe)
    assert doc["root_process_instance_id"] == SH and pipe.builder.stats().orphans_promoted == 1
    assert not any("could not be checked" in g["message"] for g in doc["gaps"])


def test_root_consistency_follows_the_engines_boundaries(shipped):
    from nexus_endpoint_core import ProcessGraph
    from nexus_endpoint_core.engine import DEFAULT_ROOT_STOP_BINARIES, root_consistency
    graph = ProcessGraph()
    for event in (lin("process_start", "init", 0, binary="/usr/lib/systemd/systemd"),
                  lin("process_start", "sh", 1, parent="init", binary=BASH),
                  lin("process_start", "mid", 2, parent="sh", binary=PY),
                  lin("process_start", "scan", 3, parent="mid", binary=PY),
                  lin("process_start", "orphaned", 4, parent="ghost", binary=PY)):     # "ghost" becomes a placeholder
        graph.apply(event)
    check = lambda bound, root, cap=3: root_consistency(graph, [f"{LIN}:{p}" for p in bound], f"{LIN}:{root}", cap,  # noqa: E731
                                                       DEFAULT_ROOT_STOP_BINARIES)
    assert check(["scan"], "scan") == check(["scan"], "mid") == check(["scan"], "sh") == "verified"
    assert check(["scan"], "init") == "contradicted"                           # beyond a stop-list process
    assert check(["scan"], "sh", cap=1) == "contradicted"                      # beyond max_ancestors
    assert check(["scan"], "mid", cap=1) == "verified"
    assert check(["scan"], "other") == "contradicted"                          # not an ancestor at all
    assert check(["orphaned"], "ghost") == "contradicted"                      # a placeholder is never a root
    assert check(["never-seen"], "sh") == "unavailable"                        # nothing is proven without the graph
    assert check(["never-seen", "scan"], "sh") == "verified" and check(["never-seen", "scan"], "other") == "unavailable"


# ================================================================== N1: a late fresh detection joins the newest generation
def test_a_late_fresh_detection_older_than_the_predecessor_joins_the_newest_generation(shipped):
    """Documented policy: there is no lower time bound. A fresh detection joins the newest incident of its root while
    ``matched_at < close_at``, however old it is; the successor's ``detected_at_utc`` may then precede its predecessor's.
    Generations are ordered by their link, never by detection time."""
    pipe = Pipe(shipped, limits=IncidentLimits(max_rule_matches=2))
    pipe.feed(sh_start(), fam(1, "f1", 50), fam(2, "f2", 51), fam(3, "f3", 52))     # f3 rolls over into a successor
    first, second = pipe.builder.incident_ids()
    pipe.feed(fam(4, "f4", 5))                                                # arrives late, older than the predecessor
    out = {d["incident_id"]: d for d in docs(pipe)}
    assert [m["rule_id"] for m in out[second]["rule_matches"]] == ["NX-LIN-103", "NX-LIN-104"]
    assert out[second]["related_incident_ids"] == [first] and len(pipe.builder.incident_ids()) == 2
    assert out[second]["detected_at_utc"] < out[first]["detected_at_utc"]


def test_a_predecessor_created_and_rolled_over_in_one_call_is_still_retained_after_its_ack(shipped):
    """B1 edge case: the predecessor was staged in the same ``process()`` call that rolled it over, so its state is built at
    commit with ``closing`` set; ``rolled`` must be carried too, or its closed version's ack would release it early."""
    scratch = Pipe(shipped)                                                   # the engine sees the events; no builder is fed
    events = [sh_start(), *lab("p1", 1), lin("process_start", "scan", 10, parent="sh", binary=PY), *scan(10.5, 15, step=0.2)]
    fresh = []
    for event in events:
        scratch.graph.apply(event)
        fresh += scratch.engine.evaluate(scratch.graph, event).matches
    assert [m.rule.id for m in fresh] == ["NX-LIN-003", "NX-LIN-002"]
    pipe = Pipe(shipped, graph=scratch.graph, limits=IncidentLimits(max_rule_matches=1))
    pipe.builder.process(scratch.graph, events[-1], EngineResult(tuple(fresh), ()))     # both matches in ONE call
    assert pipe.builder.stats().merges_overflowed == 1
    old, new = pipe.builder.incident_ids()
    assert pipe.builder._incidents[old].closing and pipe.builder._incidents[old].rolled
    for pending in pipe.builder.flush():
        pipe.builder.ack(pending)
    assert pipe.builder.incident_ids() == (old, new)                          # not due: retained, with its keys
    assert any(owner == old for owner in pipe.builder._keys.values())
    assert pipe.builder.stats().incidents_released == 0


def natural_same_call_story() -> list:
    """Real engine output, no hand-built EngineResult (Omar's review of 37f980f): one event completes NX-LIN-001 and
    NX-LIN-003 for the same root, and a later connection repeats both detections inside their window."""
    exfil = "/lab/bin/exfil"
    return [lin("process_start", "sshd", 0.0, binary="/usr/sbin/sshd"),
            lin("process_start", "py", 0.5, parent="sshd", binary=PY),
            lin("process_start", "sh", 1.0, parent="py", binary=BASH),
            lin("process_start", "x", 1.5, parent="sh", binary=exfil),
            lin("file_access", "x", 2.0, parent="sh", binary=exfil,
                file={"path": "/lab/protected/confidential.txt", "operation": "read"}),
            lin("network_connect", "x", 2.5, parent="sh", binary=exfil, network={"dst_ip": "192.168.20.10", "dst_port": 4444}),
            lin("network_connect", "x", 10.0, parent="sh", binary=exfil, network={"dst_ip": "192.168.20.10", "dst_port": 4445})]


@pytest.mark.parametrize("ack_each", [True, False], ids=["ack-after-every-event", "ack-at-the-end"])
def test_a_natural_single_event_rollover_keeps_its_predecessor_whatever_the_ack_timing(shipped, ack_each):
    pipe = Pipe(shipped, limits=IncidentLimits(max_rule_matches=1))
    for event in natural_same_call_story():
        pipe.feed(event)
        if ack_each:
            for pending in pipe.builder.flush():
                pipe.builder.ack(pending)
    assert [m.rule.id for m in pipe.results[5].matches] == ["NX-LIN-001", "NX-LIN-003"]     # one real call, two fresh matches
    for pending in pipe.builder.flush():
        pipe.builder.ack(pending)
    stats = pipe.builder.stats()
    assert (stats.merges_overflowed, stats.orphans_promoted, stats.incidents_created, stats.incidents_released) == (1, 0, 2, 0)
    assert stats.repeats_merged == 2 and len(pipe.builder.incident_ids()) == 2
