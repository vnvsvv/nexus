"""A4b-A foundations: the complete match on a SuppressedMatch, and the detached snapshot a builder retains.

Nothing here changes what A4a publishes (test_incident_a4a.py is untouched and still the authority for that; the
byte-for-byte comparison against the A4a baseline is a separate, private differential run). These tests pin the new
internal structures: ``SuppressedMatch.match`` and the retained ``_Snapshot`` with its bounds and isolation.
"""
from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest
from nexus_endpoint_core import EngineMatch, ProcessGraph, RuleEngine, SuppressedMatch, load_rules
from nexus_endpoint_core import incident as incident_module
from nexus_endpoint_core.incident import (MAX_EVIDENCE, MAX_PROCESS_NODES, IncidentBuilderError, IncidentLimits,
                                          _reduced)
from test_incident_a4a import (BASH, CURL, LIN, NOW, PY, RULES, WIN, Pipe, l1, lab_run, lin, scan, stamp, win)

LAB_WIN = "C:\\Lab\\bin\\lab-test.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"


@pytest.fixture(scope="module")
def shipped():
    return load_rules(RULES, strict=True)


def repeats_of(pipe: Pipe) -> list[SuppressedMatch]:
    return [s for r in pipe.results for s in r.suppressed]


def state_of(pipe: Pipe):
    (state,) = pipe.builder._incidents.values()
    return state


# ================================================================== SuppressedMatch.match
def assert_same_facts(repeat: SuppressedMatch, fresh_like: EngineMatch) -> None:
    assert isinstance(fresh_like, EngineMatch)
    assert fresh_like.rule is repeat.rule
    assert fresh_like.root_process_instance_id == repeat.root_process_instance_id
    assert fresh_like.matched_at == repeat.matched_at and fresh_like.trigger_event_id == repeat.trigger_event_id
    assert dict(fresh_like.bindings) == dict(repeat.bindings)
    assert {k: v.event_id for k, v in fresh_like.events.items()} == {k: v.event_id for k, v in repeat.events.items()}
    assert all(fresh_like.events[k] is repeat.events[k] for k in repeat.events)     # the very objects, no copies


def test_a_single_rule_repeat_carries_its_full_match_including_the_response_target(shipped):
    pipe = Pipe(shipped, WIN, strict=False)
    pipe.feed(win("process_start", "shell", 0, binary=CMD),
              win("process_start", "lab1", 1, parent="shell", binary=LAB_WIN),
              win("process_start", "lab2", 2, parent="shell", binary=LAB_WIN))
    (fresh,), (repeat,) = pipe.matches(), repeats_of(pipe)
    assert fresh.response_target_process_id == f"{WIN}:lab1"
    assert_same_facts(repeat, repeat.match)
    inner = repeat.match
    assert inner is not fresh and inner.response_target_process_id == f"{WIN}:lab2"     # its own detection, not the first
    assert dict(inner.process_by_step) == {"bin": f"{WIN}:lab2"}
    assert inner.counted_process_id is None and inner.distinct_count is None
    assert inner.root_parent_missing == fresh.root_parent_missing and inner.placeholder_process_ids == ()


def test_a_sequence_repeat_carries_its_full_match(shipped):
    pipe = Pipe(shipped, strict=False)
    story = l1()
    pipe.feed(*story, lin("network_connect", "curl", 8, parent="bash", binary=CURL))
    (fresh,), (repeat,) = pipe.matches(), repeats_of(pipe)
    inner = repeat.match
    assert_same_facts(repeat, inner)
    assert inner.rule.kind == "sequence" and inner.root_process_instance_id == fresh.root_process_instance_id
    assert dict(inner.process_by_step).keys() == dict(repeat.bindings).keys()
    assert inner.response_target_process_id == (f"{LIN}:" + inner.process_by_step[inner.rule.response.target_step].split(":", 1)[1]
                                                if inner.rule.response is not None else None)
    assert inner.counted_process_id is None and inner.distinct_count is None


def test_a_threshold_repeat_carries_the_counting_process_and_the_distinct_count(shipped):
    pipe = Pipe(shipped, strict=False)
    pipe.feed(lin("process_start", "sh", 0, binary=BASH), lin("process_start", "scan", 0.5, parent="sh", binary=PY),
              *scan(1, 18))
    (fresh,) = pipe.matches()
    repeats = repeats_of(pipe)
    assert len(repeats) == 3 and fresh.distinct_count == 15
    for repeat in repeats:
        inner = repeat.match
        assert_same_facts(repeat, inner)
        assert inner.counted_process_id == f"{LIN}:scan" == fresh.counted_process_id
        assert inner.distinct_count is not None and inner.distinct_count >= 15
        assert len(inner.bindings) == len(repeat.bindings) and set(inner.process_by_step) == set(repeat.bindings)
    assert [r.match.distinct_count for r in repeats] == [16, 17, 18]                  # each repeat's own window count


def test_every_engine_repeat_has_a_consistent_match(shipped):
    """Across all three kinds in one pass: no repeat the engine emits lacks its match."""
    pipe = Pipe(shipped, strict=False)
    pipe.feed(lin("process_start", "sh", 0, binary=BASH), lin("process_start", "scan", 0.5, parent="sh", binary=PY),
              *scan(1, 17), *l1(30), lin("network_connect", "curl", 38, parent="bash", binary=CURL))
    repeats = repeats_of(pipe)
    assert repeats and all(r.match is not None for r in repeats)
    for repeat in repeats:
        assert_same_facts(repeat, repeat.match)


def suppressed_args(shipped):
    pipe = Pipe(shipped, WIN, strict=False)
    pipe.feed(win("process_start", "shell", 0, binary=CMD),
              win("process_start", "lab1", 1, parent="shell", binary=LAB_WIN),
              win("process_start", "lab2", 2, parent="shell", binary=LAB_WIN))
    repeat = repeats_of(pipe)[0]
    args = dict(rule=repeat.rule, root_process_instance_id=repeat.root_process_instance_id, matched_at=repeat.matched_at,
                trigger_event_id=repeat.trigger_event_id, bindings=dict(repeat.bindings), events=dict(repeat.events))
    return args, repeat.match


def test_a_suppressed_match_can_still_be_built_without_a_match(shipped):
    args, inner = suppressed_args(shipped)
    plain = SuppressedMatch(**args)
    assert plain.match is None
    assert SuppressedMatch(**args, match=inner).match is inner
    SuppressedMatch(*args.values())                                              # positional, as before
    assert not hasattr(plain, "to_contract")


def test_an_inner_match_that_describes_another_detection_is_refused(shipped):
    args, inner = suppressed_args(shipped)
    other_event = args["events"]["bin"].model_copy(update={"event_id": f"{WIN}:evt-other"})
    wrong = {
        "rule": shipped.get("NX-LIN-003"),
        "root_process_instance_id": f"{WIN}:other-root",
        "matched_at": args["matched_at"] + timedelta(seconds=1),
        "trigger_event_id": "x",
        "bindings": {"bin": "someone-else"},
        "events": {"bin": other_event},
    }
    for key, value in wrong.items():
        with pytest.raises(ValueError):
            SuppressedMatch(**{**args, key: value}, match=inner)
    with pytest.raises(ValueError, match="EngineMatch"):
        SuppressedMatch(**args, match="not a match")
    with pytest.raises(ValueError):                                              # an equal-looking but different event
        SuppressedMatch(**{**args, "events": {"bin": args["events"]["bin"].model_copy(update={"pid": 1})}}, match=inner)


def test_the_match_is_a_reference_so_a_repeat_adds_no_event_copies(shipped):
    args, inner = suppressed_args(shipped)
    assert SuppressedMatch(**args, match=inner).match.events["bin"] is args["events"]["bin"]


# ================================================================== the retained snapshot
def renamed(events, tag: int):
    """The same story with its process ids suffixed, so that it is a different set of processes."""
    out = []
    for event in events:
        update = {"process_instance_id": f"{event.process_instance_id}-{tag}"}
        if event.parent_process_instance_id is not None:
            update["parent_process_instance_id"] = f"{event.parent_process_instance_id}-{tag}"
        out.append(event.model_copy(update=update))
    return out


def incident_pipe(shipped, **kw) -> Pipe:
    pipe = Pipe(shipped, **kw)
    pipe.feed(*l1())
    return pipe


def frozen_view(snapshot) -> dict:
    """Everything a snapshot holds, as plain data, for before/after comparison."""
    return {
        "order": snapshot.order, "bound": snapshot.bound_pids, "protected": sorted(snapshot.protected),
        "path": sorted(snapshot.path), "dropped": (snapshot.dropped_nodes, snapshot.dropped_events),
        "nodes": {k: copy.deepcopy(v.__dict__) for k, v in snapshot.nodes.items()},
        "parents": {k: None if v is None else copy.deepcopy(v.__dict__) for k, v in snapshot.parents.items()},
        "chosen": [e.model_dump(mode="python") for e in snapshot.chosen],
        "matches": [(m.rule.id, dict(m.bindings), {k: e.model_dump(mode="python") for k, e in m.events.items()},
                     dict(m.process_by_step), m.root_process_instance_id, m.matched_at) for m in snapshot.matches],
    }


def test_a_snapshot_is_retained_with_each_incident_and_bounded(shipped):
    pipe = incident_pipe(shipped)
    snap = state_of(pipe).snapshot
    assert snap is not None and len(snap.matches) == 1
    assert len(snap.nodes) == len(snap.order) <= MAX_PROCESS_NODES and len(snap.chosen) <= MAX_EVIDENCE
    sizes = pipe.builder.retained_sizes()
    assert sizes["snapshots"] == 1 and sizes["events"] == len(snap.chosen) and sizes["matches"] == 1
    assert all(sizes[k] <= pipe.builder.retained_bounds()[k] for k in sizes)


def test_the_snapshot_copies_events_nodes_and_the_match(shipped):
    pipe = incident_pipe(shipped)
    snap = state_of(pipe).snapshot
    (match,) = pipe.matches()
    graph_events = {e.event_id: e for pid in snap.order for e in pipe.graph.events_for([pid], incident_module._ALL_TYPES)}
    for event in snap.chosen:
        original = graph_events.get(event.event_id) or next(e for e in match.events.values() if e.event_id == event.event_id)
        assert event is not original and event.model_dump() == original.model_dump()
        assert event.attributes is not original.attributes
    for pid, node in snap.nodes.items():
        assert node is not pipe.graph.get(pid)
        assert (node.children, node.file_events, node.network_events, node.dns_events, node.rule_hits) == (set(), [], [], [], [])
    (isolated,) = snap.matches
    assert isolated is not match and dict(isolated.bindings) == dict(match.bindings)
    chosen_by_id = {e.event_id: e for e in snap.chosen}
    assert all(chosen_by_id[e.event_id] is e for e in isolated.events.values())     # the match uses the retained copies
    assert all(e is not match.events[k] for k, e in isolated.events.items())


def test_a_snapshot_does_not_change_when_the_graph_changes(shipped):
    pipe = incident_pipe(shipped)
    before = frozen_view(state_of(pipe).snapshot)
    # more events for the same processes, a process that takes over, then garbage collection far in the future
    pipe.graph.apply(lin("file_access", "cat", 5, parent="bash", binary="/usr/bin/cat",
                         file={"path": "/tmp/more.txt", "operation": "write"}))
    pipe.graph.apply(lin("process_exit", "curl", 6, parent="bash", binary=CURL))
    for node in list(pipe.graph.nodes.values()):                     # placeholder resolution and in-place edits
        node.binary = "/changed"
        node.placeholder = not node.placeholder
        node.parent_process_instance_id = "someone-else"
        node.file_events.append("injected")
        node.children.add("injected")
    for cached in pipe.graph.events.values():                        # the graph's own cached events
        cached.attributes["graph"] = {"deep": [1]}
    pipe.graph.gc(NOW + timedelta(days=30))
    assert frozen_view(state_of(pipe).snapshot) == before


def test_a_snapshot_does_not_change_when_the_callers_objects_change(shipped):
    events = l1()
    pipe = Pipe(shipped)
    pipe.feed(*events)
    before = frozen_view(state_of(pipe).snapshot)
    document = pipe.builder.flush()[0].document
    (match,) = pipe.matches()
    for event in events:                                              # mutate every caller-owned object, nested data included
        event.attributes["injected"] = {"deep": [1, 2, 3]}
        event.binary = "/changed"
        if event.network is not None:
            event.network.dst_port = 1
    match.events["read"].attributes["x"] = 1
    assert frozen_view(state_of(pipe).snapshot) == before
    (pending,) = pipe.builder.flush()
    assert pending.document == document                              # the frozen version is the same bytes


def test_a_snapshot_is_released_with_its_incident_and_the_tombstone_is_bounded(shipped):
    pipe = Pipe(shipped, limits=IncidentLimits(close_grace_seconds=1, idle_close_seconds=5, remembered_ids=2))
    for k in range(4):
        pipe.feed(*renamed(l1(1000 * k), k))                         # four stories of distinct processes: four incidents
    assert pipe.builder.retained_sizes()["snapshots"] == len(pipe.builder.incident_ids()) >= 3
    for _ in range(3):
        for pending in pipe.builder.flush():
            pipe.builder.ack(pending)
    sizes = pipe.builder.retained_sizes()
    assert sizes["snapshots"] == len(pipe.builder.incident_ids())
    assert sizes["tombstones"] <= 2
    for pending in pipe.builder.flush():
        pipe.builder.ack(pending)
    # whatever is released leaves no snapshot behind, and a tombstone keeps only root, close time and last version
    released = list(pipe.builder._released.items())
    assert released and len(released) <= 2
    for incident_id, tomb in released:
        assert incident_id not in pipe.builder._incidents
        assert tomb.root_process_instance_id.startswith(LIN) and tomb.last_version >= 1
        assert tomb.close_at.tzinfo is not None


def test_a_tombstone_records_root_close_time_and_last_version(shipped):
    pipe = Pipe(shipped, limits=IncidentLimits(close_grace_seconds=1, idle_close_seconds=5))
    pipe.feed(*l1(), lin("process_start", "later", 300, binary=BASH))     # moves the watermark past the window
    (first,) = pipe.builder.flush()
    (incident_id,) = pipe.builder.incident_ids()
    state = pipe.builder._incidents[incident_id]
    close_at, root = state.close_at, state.body["root_process_instance_id"]
    pipe.builder.ack(first)
    assert pipe.builder.incident_ids() == ()
    tomb = pipe.builder._released[incident_id]
    assert (tomb.root_process_instance_id, tomb.close_at, tomb.last_version) == (root, close_at, first.version)
    assert pipe.builder.retained_sizes()["snapshots"] == 0


def test_maximum_size_incident_stays_within_the_snapshot_bounds(shipped):
    """200 events and 50 processes are the contract's maximum; the snapshot never exceeds them."""
    pipe = Pipe(shipped, strict=False)
    pipe.feed(lin("process_start", "sh", 0, binary=BASH), lin("process_start", "scan", 0.5, parent="sh", binary=PY))
    for i in range(60):                                                  # many children of the scanner: process set above 50
        pipe.feed(lin("process_start", f"kid{i}", 0.6 + i * 0.001, parent="scan", binary="/usr/bin/true"))
        for j in range(5):
            pipe.feed(lin("dns_query", f"kid{i}", 0.7 + i * 0.001 + j * 0.0001, parent="scan", binary="/usr/bin/true",
                          dns={"query": f"q{i}-{j}.example", "answers": []}))
    pipe.feed(*scan(2, 15))
    snap = state_of(pipe).snapshot
    assert snap is not None
    assert len(snap.nodes) <= MAX_PROCESS_NODES and len(snap.parents) <= MAX_PROCESS_NODES
    assert len(snap.chosen) <= MAX_EVIDENCE
    sizes, bounds = pipe.builder.retained_sizes(), pipe.builder.retained_bounds()
    assert all(sizes[k] <= bounds[k] for k in sizes)
    assert snap.dropped_nodes >= 0 and snap.dropped_events >= 0


# ================================================================== failure atomicity and the interface guard
def retained(pipe: Pipe):
    return (dict(pipe.builder.retained_sizes()), dict(pipe.builder.state_sizes()), pipe.builder.incident_ids(),
            str(pipe.builder.stats()), list(pipe.builder._released))


def test_a_refused_match_retains_no_snapshot(shipped):
    pipe = Pipe(shipped, strict=True)
    pipe.feed(lin("process_start", "login", 0, binary=BASH))
    before = retained(pipe)
    bad = l1(1)
    bad[-1] = bad[-1].model_copy(update={"command_line": "bad \udcff"})        # a lone surrogate: cannot be published
    with pytest.raises(IncidentBuilderError):
        pipe.feed(*bad)
    assert retained(pipe) == before
    lenient = Pipe(shipped, strict=False)
    lenient.feed(lin("process_start", "login", 0, binary=BASH), *bad)
    assert lenient.builder.stats().matches_unserializable == 1 and lenient.builder.retained_sizes()["snapshots"] == 0


def test_a_capacity_refusal_and_a_suppressed_refusal_retain_nothing(shipped):
    pipe = Pipe(shipped, limits=IncidentLimits(max_incidents=1))
    pipe.feed(*l1())
    before = retained(pipe)
    with pytest.raises(IncidentBuilderError, match="refused"):
        pipe.feed(*l1(500))
    assert retained(pipe) == before
    storm = Pipe(shipped)
    with pytest.raises(IncidentBuilderError, match="A4b"):
        storm.feed(lin("process_start", "scan", 0, binary=PY), *scan(1, 16))
    assert storm.builder.stats().repeats_unsupported == 0 and storm.builder.retained_sizes()["snapshots"] == 1


def test_a_copy_failure_is_an_unserializable_refusal_not_a_partial_state(shipped, monkeypatch):
    pipe = Pipe(shipped)
    pipe.feed(lin("process_start", "login", 0, binary=BASH))
    before = retained(pipe)

    def broken(self, *args, **kwargs):
        raise TypeError("cannot copy")
    monkeypatch.setattr(type(l1()[0]), "model_copy", broken)
    with pytest.raises(IncidentBuilderError, match="published faithfully") as caught:
        pipe.feed(*l1(1))
    assert isinstance(caught.value.__cause__, incident_module._Unserializable)
    monkeypatch.undo()
    assert retained(pipe) == before


def test_the_build_interface_refuses_several_matches_until_merging_exists(shipped):
    pipe = incident_pipe(shipped)
    snap = state_of(pipe).snapshot
    two = incident_module._Snapshot(**{**{f: getattr(snap, f) for f in snap.__dataclass_fields__},
                                       "matches": (snap.matches[0], snap.matches[0])})
    with pytest.raises(IncidentBuilderError, match="not available yet"):
        pipe.builder._build(two)


def test_reduced_node_copy_keeps_identity_and_drops_activity_lists(shipped):
    pipe = incident_pipe(shipped)
    node = pipe.graph.get(f"{LIN}:bash")
    node.file_events.append("x"); node.children.add("c")
    small = _reduced(node)
    assert small is not node and small.process_instance_id == node.process_instance_id and small.pid == node.pid
    assert small.file_events == [] and small.children == set() and node.file_events == ["x"] and "c" in node.children


def test_the_snapshot_records_the_graphs_answer_for_each_parent_on_the_path(shipped):
    pipe = incident_pipe(shipped)
    snap = state_of(pipe).snapshot
    wanted = {snap.nodes[pid].parent_process_instance_id for pid in snap.order if pid in snap.path} - {None}
    assert set(snap.parents) == wanted and wanted
    for parent_id, recorded in snap.parents.items():
        live = pipe.graph.get(parent_id)
        assert (recorded is None) == (live is None)
        if live is not None:
            assert recorded is not live and recorded.placeholder == live.placeholder and recorded.pid == live.pid
