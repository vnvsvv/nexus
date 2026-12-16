"""A4b-B prerequisites (Omar's findings on PR #23): O-N1 internal consistency of ``EngineMatch`` / ``SuppressedMatch.match``
and O-N2 one event id, one content.

``check_match_consistency`` is STRUCTURAL: it proves the facts a consumer relies on agree with each other, with the bound
events and with the rule's declared shape. The tests below pin what it refuses and, equally, what it does not claim
(``test_structural_validation_does_not_prove_the_root``). Graph facts are cross-checked by the incident builder.
"""
from __future__ import annotations

import dataclasses
from datetime import timedelta

import pytest
from nexus_endpoint_core import EngineMatch, EngineResult, SuppressedMatch, load_rules
from nexus_endpoint_core.engine import check_match_consistency, events_agree
from nexus_endpoint_core.incident import IncidentBuilder, IncidentBuilderError, _Unrepresentable
from test_incident_a4a import BASH, LIN, PY, RULES, WIN, Pipe, counter_ids, fixture_events, l1, lin, scan, win

LAB_WIN = "C:\\Lab\\bin\\lab-test.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"
LAB_LIN = "/lab/bin/lab-test"


@pytest.fixture(scope="module")
def shipped():
    return load_rules(RULES, strict=True)


def last_result(pipe: Pipe, events: list, endpoint: str = LIN):
    """Feed all but the last event through the builder; evaluate the last one only, and return it with its result and graph."""
    pipe.feed(*events[:-1])
    last = events[-1]
    pipe.graph.apply(last)
    return last, pipe.engine.evaluate(pipe.graph, last)


@pytest.fixture(scope="module")
def sequence(shipped):                                           # NX-LIN-001: a sequence rule without response
    pipe = Pipe(shipped, strict=False)
    last, result = last_result(pipe, l1())
    (match,) = result.matches
    return pipe, last, match


@pytest.fixture(scope="module")
def threshold(shipped):                                          # NX-LIN-002: a threshold rule
    pipe = Pipe(shipped, strict=False)
    events = [lin("process_start", "sh", 0, binary=BASH), lin("process_start", "scan", 0.5, parent="sh", binary=PY), *scan(1, 15)]
    last, result = last_result(pipe, events)
    (match,) = result.matches
    return pipe, last, match


@pytest.fixture(scope="module")
def single(shipped):                                             # NX-WIN-002: a single rule with a response
    pipe = Pipe(shipped, WIN, strict=False)
    events = [win("process_start", "shell", 0, binary=CMD), win("process_start", "lab1", 1, parent="shell", binary=LAB_WIN)]
    last, result = last_result(pipe, events, WIN)
    (match,) = result.matches
    return pipe, last, match


@pytest.fixture(scope="module")
def sequence_with_response(shipped):                             # NX-LIN-003: a sequence rule with a response
    pipe = Pipe(shipped, strict=False)
    events = [lin("process_start", "bin", 0, binary=LAB_LIN), lin("network_connect", "bin", 1, binary=LAB_LIN)]
    last, result = last_result(pipe, events)
    (match,) = result.matches
    return pipe, last, match


def swap(match: EngineMatch, **changes) -> EngineMatch:
    """A match that differs from the engine's, built without the strict check (EngineMatch itself stays permissive)."""
    return dataclasses.replace(match, **changes)


def drop(mapping, key):
    return {k: v for k, v in mapping.items() if k != key}


def repeat_of(match: EngineMatch) -> dict:
    return dict(rule=match.rule, root_process_instance_id=match.root_process_instance_id, matched_at=match.matched_at,
                trigger_event_id=match.trigger_event_id, bindings=dict(match.bindings), events=dict(match.events))


# ================================================================== O-N1: what the engine really produces is consistent
def test_every_engine_match_and_repeat_is_consistent_across_the_three_kinds(shipped):
    pipe = Pipe(shipped, strict=False)
    pipe.feed(lin("process_start", "sh", 0, binary=BASH), lin("process_start", "scan", 0.5, parent="sh", binary=PY),
              *scan(1, 60), *l1(70))                              # a threshold storm with truncation, then a sequence
    repeats = [s for r in pipe.results for s in r.suppressed]
    assert pipe.matches() and repeats and all(r.match is not None for r in repeats)
    for match in [*pipe.matches(), *(r.match for r in repeats)]:
        check_match_consistency(match)


@pytest.mark.parametrize("name,endpoint", [("NX-LIN-001", LIN), ("NX-LIN-001.benign", LIN), ("NX-WIN-001", WIN)])
def test_every_match_and_repeat_the_engine_builds_for_the_shipped_fixtures_is_consistent(shipped, name, endpoint):
    """The engine builds its repeats without running the O(bindings) check (a threshold storm builds one per event), so this
    is the net that every shipped scenario's fresh matches and repeats still pass it."""
    pipe = Pipe(shipped, endpoint, strict=False)
    pipe.feed(*fixture_events(name))
    for result in pipe.results:
        for match in [*result.matches, *(s.match for s in result.suppressed)]:
            check_match_consistency(match)


def test_a_consistent_hand_built_match_without_events_is_still_a_valid_data_object(sequence):
    """EngineMatch stays permissive (existing tests build partial ones); only consumers and SuppressedMatch.match check."""
    _, _, match = sequence
    partial = swap(match, events={})
    with pytest.raises(ValueError, match="every binding needs its bound event"):
        check_match_consistency(partial)


def case_ids(cases):
    return [label for label, *_ in cases]


def sequence_cases(match: EngineMatch):
    first = next(iter(match.bindings))
    other = next(s for s in match.bindings if s != first)
    inferred = match.events[first].model_copy(
        update={"attributes": {**match.events[first].attributes, "identity_resolution": "pid_start_time"}})
    return [
        ("process_of_a_step_is_not_its_event_process", dict(process_by_step={**match.process_by_step, first: f"{LIN}:elsewhere"}),
         "is not the process of event"),
        ("a_step_has_no_process", dict(process_by_step=drop(match.process_by_step, first)), "process_by_step must give"),
        ("a_binding_has_no_event", dict(events=drop(match.events, first)), "every binding needs its bound event"),
        ("matched_at_is_not_the_latest_bound_time", dict(matched_at=match.matched_at + timedelta(seconds=1)), "latest bound event"),
        ("matched_at_is_earlier_than_the_latest", dict(matched_at=match.matched_at - timedelta(milliseconds=1)), "latest bound event"),
        ("identity_doubt_without_an_inferred_event", dict(identity_inferred_event_ids=(match.bindings[first],)),
         "identity_resolution is not native"),
        ("an_inferred_event_without_the_doubt", dict(events={**match.events, first: inferred}), "identity_resolution is not native"),
        ("a_response_target_for_a_rule_without_response", dict(response_target_process_id=match.process_by_step[first]),
         "has no response"),
        ("a_binding_that_is_not_a_step", dict(bindings={**match.bindings, "extra": match.bindings[other]},
                                              events={**match.events, "extra": match.events[other]},
                                              process_by_step={**match.process_by_step, "extra": match.process_by_step[other]}),
         "are not the steps of"),
        ("a_step_is_missing", dict(bindings=drop(match.bindings, other), events=drop(match.events, other),
                                   process_by_step=drop(match.process_by_step, other)), "are not the steps of"),
        ("an_event_of_the_wrong_type", dict(events={**match.events, first: match.events[first].model_copy(update={"event_type": "dns_query"})}),
         "needs a"),
        ("an_event_of_the_wrong_os", dict(events={**match.events, first: match.events[first].model_copy(update={"os": "windows"})}),
         "rule NX-LIN-001 is linux"),
        ("a_root_parent_both_placeholder_and_missing", dict(root_parent_is_placeholder=True, root_parent_missing=True), "both a placeholder"),
        ("duplicate_placeholder_ids", dict(placeholder_process_ids=("a", "a")), "distinct non-empty"),
        ("a_count_on_a_sequence_match", dict(counted_process_id=match.process_by_step[first]), "threshold matches only"),
        ("a_distinct_count_on_a_sequence_match", dict(distinct_count=3), "threshold matches only"),
    ]


def test_each_sequence_inconsistency_is_refused_by_the_check_and_by_a_suppressed_match(sequence):
    _, _, match = sequence
    cases = sequence_cases(match)
    assert len(cases) >= 16
    for label, changes, message in cases:
        bad = swap(match, **changes)
        with pytest.raises(ValueError, match=message):
            check_match_consistency(bad)
        with pytest.raises(ValueError):                                  # the repeat cannot carry it either (O-N1)
            SuppressedMatch(**repeat_of(match), match=bad)


def threshold_cases(match: EngineMatch):
    rule = match.rule.threshold
    trigger = next(k for k, v in match.bindings.items() if v == match.trigger_event_id)
    keys = [k for k in match.bindings if k != trigger]
    first, second = keys[0], keys[1]
    ten = [*keys[: rule.min_distinct - 2], trigger]                          # min_distinct - 1 hits, the trigger among them
    same_value = match.events[second].model_copy(update={"event_id": f"{LIN}:evt-dup", "network": match.events[first].network})
    renamed = {("hit_099" if k == second else k): v for k, v in match.bindings.items()}
    return [
        ("counted_process_is_not_the_hits_process", dict(counted_process_id=f"{LIN}:elsewhere"), "belong to the counted process"),
        ("distinct_count_below_the_minimum", dict(distinct_count=rule.min_distinct - 1), "below min_distinct"),
        ("distinct_count_smaller_than_the_hits_show", dict(distinct_count=len(match.bindings) - 1), "not supported|below min_distinct"),
        ("no_counted_process", dict(counted_process_id=None), "needs counted_process_id"),
        ("no_distinct_count", dict(distinct_count=None), "needs counted_process_id"),
        ("hits_not_numbered_from_one", dict(bindings=renamed, events={("hit_099" if k == second else k): v for k, v in match.events.items()},
                                            process_by_step={("hit_099" if k == second else k): v for k, v in match.process_by_step.items()}),
         "hit_001..hit_N"),
        ("fewer_hits_than_the_minimum", dict(bindings={k: match.bindings[k] for k in ten}, events={k: match.events[k] for k in ten},
                                             process_by_step={k: match.process_by_step[k] for k in ten}),
         "fewer than min_distinct"),
        ("two_hits_share_one_value", dict(events={**match.events, second: same_value}, bindings={**match.bindings, second: same_value.event_id}),
         "not supported"),
        ("a_response_on_a_threshold_match", dict(response_target_process_id=match.counted_process_id), "has no response"),
    ]


def test_each_threshold_inconsistency_is_refused(threshold):
    _, _, match = threshold
    check_match_consistency(match)
    cases = threshold_cases(match)
    for label, changes, message in cases:
        bad = swap(match, **changes)
        with pytest.raises(ValueError, match=message):
            check_match_consistency(bad)
    assert len({label for label, *_ in cases}) == len(cases)


def test_a_threshold_hit_with_no_countable_value_or_another_group_is_refused(threshold):
    _, _, match = threshold
    first = next(iter(match.bindings))
    no_port = match.events[first].model_copy(update={"network": match.events[first].network.model_copy(update={"dst_port": None})})
    with pytest.raises(ValueError, match="no countable value"):
        check_match_consistency(swap(match, events={**match.events, first: no_port}))


def test_response_target_must_be_the_target_steps_process(single, sequence_with_response):
    for _, _, match in (single, sequence_with_response):
        check_match_consistency(match)
        assert match.response_target_process_id is not None
        with pytest.raises(ValueError, match="response target step"):
            check_match_consistency(swap(match, response_target_process_id=f"{match.root_process_instance_id}:x"))
        with pytest.raises(ValueError, match="response target step"):
            check_match_consistency(swap(match, response_target_process_id=None))


def test_structural_validation_does_not_prove_the_root(sequence):
    """Documented limit: a root that is not an ancestor of the bound processes is a graph fact, not checked here."""
    _, _, match = sequence
    check_match_consistency(swap(match, root_process_instance_id=f"{LIN}:not-an-ancestor"))


# ================================================================== O-N1 in the builder: refusal semantics and graph facts
def fresh_builder(pipe: Pipe, *, strict: bool):
    endpoint = pipe.builder.endpoint_id
    return IncidentBuilder(pipe.engine, os=pipe.builder.os, strict=strict, id_factory=counter_ids(endpoint))


def test_the_builder_refuses_an_inconsistent_match_and_keeps_its_semantics(sequence):
    pipe, last, match = sequence
    first = next(iter(match.bindings))
    bad = swap(match, process_by_step={**match.process_by_step, first: f"{LIN}:elsewhere"})
    strict = fresh_builder(pipe, strict=True)
    with pytest.raises(IncidentBuilderError, match="cannot be represented: match is internally inconsistent"):
        strict.process(pipe.graph, last, EngineResult(matches=(bad,)))
    assert strict.incident_ids() == () and strict.stats().incidents_created == 0 and strict.retained_sizes()["snapshots"] == 0
    lenient = fresh_builder(pipe, strict=False)
    lenient.process(pipe.graph, last, EngineResult(matches=(bad, match)))        # the healthy match of the same result survives
    assert len(lenient.incident_ids()) == 1
    assert lenient.stats().matches_unrepresentable == 1 and lenient.retained_sizes()["snapshots"] == 1


def test_the_builder_cross_checks_graph_facts_the_structural_check_cannot_see(sequence, single):
    pipe, last, match = sequence
    assert match.root_parent_is_placeholder and not match.root_parent_missing      # l1(): the root's parent is a placeholder
    for label, changes, message in (
            ("placeholder flag cleared", dict(root_parent_is_placeholder=False), "root parent flags contradict the graph"),
            ("flagged missing instead", dict(root_parent_is_placeholder=False, root_parent_missing=True),
             "root parent flags contradict the graph"),
            ("a listed placeholder that is a real process", dict(placeholder_process_ids=(match.process_by_step[next(iter(match.bindings))],)),
             "graph says otherwise"),
            ("a listed placeholder that is not in the graph", dict(placeholder_process_ids=(f"{LIN}:ghost",)), "graph says otherwise")):
        bad = swap(match, **changes)
        check_match_consistency(bad)                                              # structurally fine: only the graph disagrees
        builder = fresh_builder(pipe, strict=True)
        with pytest.raises(IncidentBuilderError, match=message):
            builder.process(pipe.graph, last, EngineResult(matches=(bad,)))
        assert builder.incident_ids() == (), label


def test_a_bound_placeholder_process_must_be_listed(shipped):
    """A process that is a placeholder in the graph and bound by the match must appear in placeholder_process_ids."""
    pipe = Pipe(shipped, strict=False)
    events = [lin("process_start", "sh", 0, binary=BASH),
              lin("process_start", "scan", 0.5, parent="sh", binary=PY)]
    # a scan process whose own start was never seen: its first event is a network connect, so the graph holds a placeholder
    scans = scan(1, 15, proc="ghost")
    pipe.graph.apply(events[0])
    last = None
    result = None
    for event in scans:
        pipe.graph.apply(event)
        result = pipe.engine.evaluate(pipe.graph, event)
        last = event
    if not result.matches:
        pytest.skip("no match from a placeholder-only process in this rule set")
    (match,) = result.matches
    node = pipe.graph.get(match.counted_process_id)
    if not node.placeholder:
        pytest.skip("the graph did not create a placeholder here")
    check_match_consistency(match)
    unlisted = swap(match, placeholder_process_ids=())
    builder = fresh_builder(pipe, strict=True)
    with pytest.raises(IncidentBuilderError, match="does not list it"):
        builder.process(pipe.graph, last, EngineResult(matches=(unlisted,)))


# ================================================================== O-N2: one event id, one content
def with_copy(event, **update):
    return event.model_copy(update=update, deep=True)


def test_two_steps_may_share_one_event_object_or_an_identical_copy(sequence):
    _, _, match = sequence
    first, other = list(match.bindings)[:2]
    args = dict(rule=match.rule, bindings={"a": match.bindings[first], "b": match.bindings[first]},
                events={"a": match.events[first], "b": match.events[first]}, root_process_instance_id="r",
                matched_at=match.matched_at, trigger_event_id=match.bindings[first])
    EngineMatch(**args)                                                       # the same object twice
    EngineMatch(**{**args, "events": {"a": match.events[first], "b": with_copy(match.events[first])}})   # an identical copy


@pytest.mark.parametrize("change", [
    {"command_line": "different"}, {"pid": 99999}, {"attributes": {"x": "other"}}, {"timestamp_utc": "2026-11-15T10:00:00.001Z"}],
    ids=["command_line", "pid", "attributes", "timestamp"])
def test_two_steps_may_not_bind_one_event_id_with_different_content(sequence, change):
    _, _, match = sequence
    first = next(iter(match.bindings))
    event = match.events[first]
    args = dict(rule=match.rule, bindings={"a": event.event_id, "b": event.event_id}, events={"a": event, "b": with_copy(event, **change)},
                root_process_instance_id="r", matched_at=match.matched_at, trigger_event_id=event.event_id)
    with pytest.raises(ValueError, match="bound twice with different content"):
        EngineMatch(**args)
    with pytest.raises(ValueError, match="bound twice with different content"):
        SuppressedMatch(**{k: v for k, v in args.items()})


def test_equal_looking_but_differently_published_values_do_not_agree(sequence):
    """1 == 1.0 and True == 1 in Python, but they publish as 1, 1.0 and true: not the same event."""
    _, _, match = sequence
    event = match.events[next(iter(match.bindings))]
    a, b, c = (with_copy(event, attributes={"x": v}) for v in (1, 1.0, True))
    assert a == b and a == c                                                  # plain equality is fooled
    assert not events_agree(a, b) and not events_agree(a, c) and events_agree(a, with_copy(a))
    nan = with_copy(event, attributes={"x": float("nan")})
    assert events_agree(nan, nan) and not events_agree(nan, with_copy(event, attributes={"x": None}))


def test_the_builder_still_catches_a_bound_event_changed_after_the_match_was_built(sequence):
    pipe, last, match = sequence
    first = next(iter(match.bindings))
    event = match.events[first]
    twin = with_copy(event)
    tampered = dataclasses.replace(match, bindings={**match.bindings, "twin": event.event_id},
                                   events={**match.events, "twin": twin},
                                   process_by_step={**match.process_by_step, "twin": match.process_by_step[first]})
    builder = fresh_builder(pipe, strict=True)
    assert [e.event_id for e in builder._bound_events(tampered, validate=True)].count(event.event_id) == 1   # identical: deduplicated
    twin.command_line = "changed after construction"                          # HostEvent is mutable; the match froze only its mappings
    with pytest.raises(_Unrepresentable, match="bound twice with different content"):
        builder._bound_events(tampered, validate=True)


def test_a_bound_event_that_differs_from_the_graphs_copy_is_refused_not_substituted(sequence):
    pipe, last, match = sequence
    first = next(iter(match.bindings))
    other = with_copy(match.events[first], command_line="not what the graph holds")
    bad = dataclasses.replace(match, events={**match.events, first: other})
    for strict in (True, False):
        builder = fresh_builder(pipe, strict=strict)
        if strict:
            with pytest.raises(IncidentBuilderError, match="differs from the event the match bound"):
                builder.process(pipe.graph, last, EngineResult(matches=(bad,)))
        else:
            builder.process(pipe.graph, last, EngineResult(matches=(bad,)))
            assert builder.stats().matches_unrepresentable == 1
        assert builder.incident_ids() == () and builder.retained_sizes()["snapshots"] == 0     # refused before any snapshot


def test_an_unpublishable_bound_event_keeps_its_own_refusal_reason(sequence):
    """A4a classified a tainted bound event as unserializable; a graph mismatch must not change that."""
    pipe, last, match = sequence
    first = next(iter(match.bindings))
    tainted = with_copy(match.events[first], attributes={"x": "\udcff"})
    bad = dataclasses.replace(match, events={**match.events, first: tainted})
    builder = fresh_builder(pipe, strict=False)
    builder.process(pipe.graph, last, EngineResult(matches=(bad,)))
    assert builder.stats().matches_unserializable == 1 and builder.stats().matches_unrepresentable == 0


def test_a_refusal_for_conflicting_events_is_atomic_in_a_mixed_result(sequence):
    pipe, last, match = sequence
    first = next(iter(match.bindings))
    bad = dataclasses.replace(match, events={**match.events, first: with_copy(match.events[first], pid=4242)})
    strict = fresh_builder(pipe, strict=True)
    with pytest.raises(IncidentBuilderError):
        strict.process(pipe.graph, last, EngineResult(matches=(match, bad)))
    assert strict.incident_ids() == () and strict.stats().incidents_created == 0           # the good match was not kept either
