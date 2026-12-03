"""Threshold-rule detection (task A3b phase 2) with the shipped rules NX-LIN-002 and NX-WIN-003.

Events are synthetic and follow the calling contract (``graph.apply`` then ``engine.evaluate``). A brute-force oracle
that keeps every event checks detection existence, ``distinct_count`` and evidence soundness on random streams. No live
sensor is involved.
"""
from __future__ import annotations

import itertools
import json
import random
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import yaml
from jsonschema import Draft202012Validator, FormatChecker
from nexus_contracts import HostEvent, load_schema
from nexus_endpoint_core import (EngineLimits, EngineMatch, EngineResult, ProcessGraph, RuleEngine, RuleEngineError,
                                 SuppressedMatch, load_rule, load_rules)
from nexus_endpoint_core import engine as engine_module
from nexus_endpoint_core.rules import Rule, RuleSet

ROOT = Path(__file__).resolve().parents[2]
RULES = ROOT / "contracts" / "rules"
LIN, WIN = "linux-vm-01", "windows-vm-01"
NOW = datetime(2026, 11, 15, 10, 0, 0, tzinfo=timezone.utc)
NOW_MS = engine_module._to_ms(NOW)
TARGET, OTHER = "192.168.20.10", "192.168.20.11"
COUNTERS = ("threshold_events_late", "threshold_events_ahead", "threshold_witnesses_expired",
            "threshold_witnesses_evicted", "threshold_values_expired", "threshold_values_evicted",
            "threshold_keys_expired", "threshold_keys_evicted", "threshold_values_unusable",
            "threshold_bindings_truncated")
_ids = itertools.count(1)


@pytest.fixture(scope="module")
def shipped() -> RuleSet:
    return load_rules(RULES, strict=True)


# ------------------------------------------------------------------ builders
def stamp(offset: float) -> str:
    moment = NOW + timedelta(seconds=offset)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def conn(t: float, port: int, proc: str = "scan", ip: str = TARGET, endpoint: str = LIN, parent: str | None = "sh",
         direction: str = "outbound", **extra: Any) -> HostEvent:
    linux = endpoint == LIN
    body: dict[str, Any] = {
        "event_id": f"{endpoint}:evt-{next(_ids):012x}", "endpoint_id": endpoint, "os": "linux" if linux else "windows",
        "timestamp_utc": stamp(t), "event_type": "network_connect", "process_instance_id": f"{endpoint}:{proc}",
        "pid": extra.pop("pid", 4000 + sum(map(ord, proc))),
        "binary": "/usr/bin/python3" if linux else "C:\\Lab\\bin\\scan.exe",
        "network": {"protocol": "TCP", "src_ip": "192.168.10.10", "src_port": 40000 + port, "dst_ip": ip,
                    "dst_port": port, "direction": direction}}
    if parent is not None:
        body["parent_process_instance_id"] = f"{endpoint}:{parent}"
    body.update(extra)
    return HostEvent.model_validate(body)


def feed(engine: RuleEngine, graph: ProcessGraph, *events: HostEvent) -> list[EngineResult]:
    results = []
    for event in events:
        graph.apply(event)
        results.append(engine.evaluate(graph, event))
    return results


def setup(rules: Any, endpoint: str = LIN, **kw: Any) -> tuple[RuleEngine, ProcessGraph]:
    return RuleEngine(rules, endpoint_id=endpoint, **kw), ProcessGraph()


def variant(base: str, mutate, tmp_path: Path, name: str | None = None) -> Rule:
    data = yaml.safe_load((RULES / f"{base}.yaml").read_text(encoding="utf-8"))
    mutate(data)
    folder = tmp_path / (name or "rules")
    folder.mkdir(exist_ok=True)
    path = folder / f"{base}.yaml"
    path.write_text(yaml.safe_dump(json.loads(json.dumps(data)), sort_keys=False), encoding="utf-8")
    return load_rule(path)


def small(tmp_path: Path, min_distinct: int = 4, window: float = 10, name: str | None = None, **changes: Any) -> Rule:
    def mutate(d: dict) -> None:
        d["threshold"].update(min_distinct=min_distinct, window_seconds=window, **changes)
    return variant("NX-LIN-002", mutate, tmp_path, name)


def matches(results: list[EngineResult], rule_id: str) -> list[EngineMatch]:
    return [m for r in results for m in r.matches if m.rule.id == rule_id]


def repeats(results: list[EngineResult], rule_id: str) -> list[SuppressedMatch]:
    return [m for r in results for m in r.suppressed if m.rule.id == rule_id]


def counters(engine: RuleEngine) -> dict[str, int]:
    stats = engine.stats()
    return {name: getattr(stats, name) for name in COUNTERS}


def ports(detection: EngineMatch | SuppressedMatch) -> list[int]:
    return [e.network.dst_port for e in detection.events.values()]


def times(detection: EngineMatch | SuppressedMatch) -> list[float]:
    return [round((engine_module._to_ms(engine_module.parse_utc(e.timestamp_utc)) - NOW_MS) / 1000, 3)
            for e in detection.events.values()]


def scan(n: int, step: float = 0.3, start: float = 0.0, **kw: Any) -> list[HostEvent]:
    return [conn(start + i * step, 9100 + i, **kw) for i in range(n)]


# ------------------------------------------------------------------ the shipped rules
@pytest.mark.parametrize("rule_id, endpoint", [("NX-LIN-002", LIN), ("NX-WIN-003", WIN)])
def test_fourteen_ports_do_not_fire_and_fifteen_do(shipped, rule_id, endpoint):
    engine, graph = setup(shipped, endpoint, strict=True)
    assert matches(feed(engine, graph, *scan(14, endpoint=endpoint)), rule_id) == []
    engine, graph = setup(shipped, endpoint, strict=True)
    events = scan(15, endpoint=endpoint)
    results = feed(engine, graph, *events)
    assert [len(r.matches) for r in results] == [0] * 14 + [1]
    (match,) = matches(results, rule_id)
    assert list(match.bindings) == [f"hit_{n:03d}" for n in range(1, 16)]
    assert list(match.bindings.values()) == [e.event_id for e in events]            # time order, all 15 witnesses
    assert match.trigger_event_id == events[-1].event_id and match.distinct_count == 15
    assert match.counted_process_id == f"{endpoint}:scan" and set(match.process_by_step.values()) == {f"{endpoint}:scan"}
    assert match.matched_at == engine_module.parse_utc(events[-1].timestamp_utc)
    assert match.root_process_instance_id == f"{endpoint}:scan" and match.root_parent_is_placeholder is True
    assert match.response_target_process_id is None
    body = match.to_contract().model_dump(mode="json", exclude_none=True)
    schema = load_schema("incident")["properties"]["rule_matches"]["items"]
    assert list(Draft202012Validator(schema, format_checker=FormatChecker()).iter_errors(body)) == []
    assert engine.stats().threshold_witnesses_evicted == 0


def test_inbound_connections_do_not_count(shipped):
    engine, graph = setup(shipped)
    assert matches(feed(engine, graph, *scan(20, direction="inbound")), "NX-LIN-002") == []
    assert dict(engine.state_sizes())["threshold_keys"] == 0


def test_the_windows_rule_ignores_linux_and_the_reverse(shipped):
    engine, graph = setup(shipped)
    results = feed(engine, graph, *scan(15))
    assert matches(results, "NX-WIN-003") == [] and len(matches(results, "NX-LIN-002")) == 1


def test_a_later_port_after_the_threshold_is_a_suppressed_repeat_with_the_current_evidence(shipped):
    engine, graph = setup(shipped)
    events = scan(17)
    results = feed(engine, graph, *events)
    assert len(matches(results, "NX-LIN-002")) == 1
    first, second = repeats(results, "NX-LIN-002")
    assert first.trigger_event_id == events[15].event_id and len(first.bindings) == 16
    assert second.bindings["hit_017"] == events[16].event_id


# ------------------------------------------------------------------ groups, repeats, windows
def test_ports_to_different_destination_ips_are_counted_apart(shipped):
    engine, graph = setup(shipped)
    spread = [conn(i * 0.2, 9100 + i, ip=TARGET if i % 2 else OTHER) for i in range(28)]   # 14 ports per address
    assert matches(feed(engine, graph, *spread), "NX-LIN-002") == []
    assert dict(engine.state_sizes())["threshold_keys"] == 2


def test_a_second_address_of_the_same_process_is_additional_evidence_not_a_new_match(shipped):
    engine, graph = setup(shipped)
    results = feed(engine, graph, *scan(15, ip=TARGET), *scan(15, start=5, ip=OTHER))
    (match,) = matches(results, "NX-LIN-002")
    assert {e.network.dst_ip for e in match.events.values()} == {TARGET}
    crossing = repeats(results, "NX-LIN-002")[0]                            # the second address reaches 15
    assert {e.network.dst_ip for e in crossing.events.values()} == {OTHER} and len(crossing.bindings) == 15


def test_repeated_ports_count_once_and_the_witness_is_their_latest_event(shipped):
    engine, graph = setup(shipped)
    noise = [conn(i * 0.01, 80) for i in range(120)]                         # 120 repeats of port 80 in 1.2 s
    rest = [conn(2 + i * 0.3, 9100 + i) for i in range(13)]
    assert matches(feed(engine, graph, *noise, *rest), "NX-LIN-002") == []    # 14 distinct ports
    assert dict(engine.state_sizes())["threshold_witnesses"] <= 13 + 3       # the repeats were thinned
    last = conn(6, 9200)
    (match,) = matches(feed(engine, graph, last), "NX-LIN-002")
    assert match.distinct_count == 15 and ports(match).count(80) == 1
    assert match.events[next(k for k, e in match.events.items() if e.network.dst_port == 80)] is noise[-1]


@pytest.mark.parametrize("span, fires", [(10.0, True), (10.001, False)])
def test_the_window_is_inclusive(shipped, span, fires):
    engine, graph = setup(shipped)
    events = [conn(0, 9100)] + [conn(span * (i + 1) / 14, 9101 + i) for i in range(14)]
    assert bool(matches(feed(engine, graph, *events), "NX-LIN-002")) is fires


def test_ports_that_left_the_window_no_longer_count(shipped):
    engine, graph = setup(shipped)
    old = scan(10, step=0.1)
    fresh = scan(10, step=0.1, start=12) + [conn(12.9, 9100 + i) for i in range(10, 14)]
    assert matches(feed(engine, graph, *old, *fresh), "NX-LIN-002") == []    # at most 14 in any 10 s window


def test_equal_timestamps_are_ordered_by_arrival(shipped):
    engine, graph = setup(shipped)
    events = [conn(1.0, 9100 + i) for i in range(15)]
    (match,) = matches(feed(engine, graph, *events), "NX-LIN-002")
    assert list(match.bindings.values()) == [e.event_id for e in events]


# ------------------------------------------------------------------ event time, late and repeated events
def test_a_late_event_completes_a_past_window(tmp_path):
    rule = small(tmp_path)
    engine, graph = setup([rule])
    first = [conn(0, 1), conn(1, 2), conn(20, 3)]
    late = conn(1.5, 4)                       # 18.5 s behind the watermark: late, counted, evaluated on a best effort
    results = feed(engine, graph, *first, conn(2, 5), late)
    (match,) = matches(results, "NX-LIN-002")
    assert match.trigger_event_id == late.event_id and sorted(ports(match)) == [1, 2, 4, 5]
    assert engine.stats().threshold_events_late == 2                        # 2 s and 1.5 s against watermark 20 s


def test_the_trigger_is_bound_even_when_it_is_an_older_repeat(tmp_path):
    rule = small(tmp_path)
    engine, graph = setup([rule])
    feed(engine, graph, conn(1, 1), conn(2, 2), conn(3, 3), conn(4, 4))    # match at 4 s
    late_repeat = conn(3.5, 1)                                               # port 1 again, inside the window
    (result,) = feed(engine, graph, late_repeat)
    (repeat,) = repeats([result], "NX-LIN-002")
    assert late_repeat.event_id in repeat.bindings.values() and repeat.trigger_event_id == late_repeat.event_id


def test_the_s3_counterexample_keeps_a_valid_witness(tmp_path):
    rule = small(tmp_path)
    limits = EngineLimits(threshold_lateness_seconds=10, max_witnesses_per_value=7)
    engine, graph = setup([rule], limits=limits)
    b, c, a10, a20, d = conn(6, 2), conn(7, 3), conn(10, 1), conn(20, 1), conn(15, 4)
    results = feed(engine, graph, b, c, a10, a20, d)
    (match,) = matches(results, "NX-LIN-002")
    assert match.trigger_event_id == d.event_id and match.distinct_count == 4
    assert set(match.bindings.values()) == {b.event_id, c.event_id, a10.event_id, d.event_id}
    assert engine.stats().threshold_events_late == 0


def test_a_thinned_repeat_is_replaced_by_a_valid_older_witness(tmp_path):
    rule = small(tmp_path)
    limits = EngineLimits(threshold_lateness_seconds=10, max_witnesses_per_value=7)
    engine, graph = setup([rule], limits=limits)
    b, c, a10, a12, a20, d = conn(6, 2), conn(7, 3), conn(10, 1), conn(12, 1), conn(20, 1), conn(15, 4)
    (match,) = matches(feed(engine, graph, b, c, a10, a12, a20, d), "NX-LIN-002")
    bound = set(match.bindings.values())
    assert a10.event_id in bound and a12.event_id not in bound              # in the window, but not the latest A
    assert max(times(match)) - min(times(match)) <= 10


def test_the_evidence_is_the_latest_window_and_the_latest_witness_in_it(tmp_path):
    rule = small(tmp_path, min_distinct=3)
    engine, graph = setup([rule], limits=EngineLimits(threshold_lateness_seconds=10, max_witnesses_per_value=7))
    a, b = conn(0, 1), conn(5, 2)
    d = conn(15, 4)
    c = conn(8, 3)                                       # late: [0, 10] holds A B C and [5, 15] holds B C D
    (match,) = matches(feed(engine, graph, a, b, d, c), "NX-LIN-002")
    assert set(match.bindings.values()) == {b.event_id, c.event_id, d.event_id} and match.distinct_count == 3
    engine, graph = setup([rule])
    first, early, again, third = conn(0, 1), conn(0.1, 2), conn(5, 2), conn(6, 3)
    (match,) = matches(feed(engine, graph, first, early, again, third), "NX-LIN-002")
    assert set(match.bindings.values()) == {first.event_id, again.event_id, third.event_id}    # port 2 at 5 s, not 0.1 s


def test_a_late_repeat_stays_bound_when_the_evidence_is_truncated(shipped):
    engine, graph = setup(shipped, limits=EngineLimits(max_threshold_bindings=16, threshold_lateness_seconds=10,
                                                       max_witnesses_per_value=7))
    events = scan(20)
    feed(engine, graph, *events)
    late = conn(1.0, 9105)                                                   # older than every kept witness but three
    (result,) = feed(engine, graph, late)
    (repeat,) = repeats([result], "NX-LIN-002")
    assert len(repeat.bindings) == 16 and late.event_id in repeat.bindings.values()
    assert repeat.trigger_event_id == late.event_id and len(set(ports(repeat))) >= 15


def test_a_seeded_placeholder_start_is_never_counted(tmp_path):
    def mutate(d: dict) -> None:
        d["threshold"].update(event_type="process_start", where={}, distinct_field="binary", group_by=None,
                              min_distinct=2)
        del d["threshold"]["group_by"]
    rule = variant("NX-LIN-002", mutate, tmp_path)
    engine, graph = setup([rule])
    starts = [HostEvent.model_validate({
        "event_id": f"{LIN}:evt-{next(_ids):012x}", "endpoint_id": LIN, "os": "linux", "timestamp_utc": stamp(i),
        "event_type": "process_start", "process_instance_id": f"{LIN}:p", "pid": 500, "binary": f"/usr/bin/b{i}",
        "attributes": {"placeholder": True}}) for i in range(3)]
    assert matches(feed(engine, graph, *starts), "NX-LIN-002") == []
    assert engine.stats().placeholder_starts_skipped == 3 and dict(engine.state_sizes())["threshold_keys"] == 0


def test_a_redelivery_after_the_seen_horizon_adds_no_witness(shipped):
    engine, graph = setup(shipped, limits=EngineLimits(max_seen_events=1))
    events = scan(15)
    feed(engine, graph, *events)
    witnesses = dict(engine.state_sizes())["threshold_witnesses"]
    (again,) = feed(engine, graph, events[3])
    assert again.disposition == "evaluated" and dict(engine.state_sizes())["threshold_witnesses"] == witnesses
    assert len(repeats([again], "NX-LIN-002")) == 1


# ------------------------------------------------------------------ process identity
def test_processes_sharing_a_pid_are_counted_apart(shipped):
    engine, graph = setup(shipped)
    one = [conn(i * 0.2, 9100 + i, proc="first", pid=4242) for i in range(8)]
    two = [conn(2 + i * 0.2, 9200 + i, proc="second", pid=4242) for i in range(8)]
    assert matches(feed(engine, graph, *one, *two), "NX-LIN-002") == []
    assert dict(engine.state_sizes())["threshold_keys"] == 2


def test_sibling_processes_are_separate_detections_under_one_root(shipped):
    engine, graph = setup(shipped)
    feed(engine, graph, HostEvent.model_validate({
        "event_id": f"{LIN}:evt-{next(_ids):012x}", "endpoint_id": LIN, "os": "linux", "timestamp_utc": stamp(-1),
        "event_type": "process_start", "process_instance_id": f"{LIN}:sh", "pid": 300, "binary": "/usr/bin/bash"}))
    results = feed(engine, graph, *scan(15, proc="a"), *scan(15, start=1, proc="b"))
    found = matches(results, "NX-LIN-002")
    assert [m.counted_process_id for m in found] == [f"{LIN}:a", f"{LIN}:b"]
    assert {m.root_process_instance_id for m in found} == {f"{LIN}:sh"}       # one root, two counting processes


def test_suppression_is_per_counting_process_and_slides(shipped):
    engine, graph = setup(shipped)
    feed(engine, graph, *scan(15))
    within = feed(engine, graph, *scan(15, start=100))                     # 100 s later: still suppressed
    assert matches(within, "NX-LIN-002") == [] and repeats(within, "NX-LIN-002")
    after = feed(engine, graph, *scan(15, start=300))                      # a gap over 120 s: a new detection
    assert len(matches(after, "NX-LIN-002")) == 1


def test_placeholder_and_inferred_identities_are_reported(shipped):
    engine, graph = setup(shipped)
    events = [conn(i * 0.3, 9100 + i, parent=None, attributes={"identity_resolution": "pid_start_time"})
              for i in range(15)]
    (match,) = matches(feed(engine, graph, *events), "NX-LIN-002")
    assert graph.get(f"{LIN}:scan").placeholder and match.placeholder_process_ids == (f"{LIN}:scan",)
    assert match.identity_inferred_event_ids == tuple(e.event_id for e in events)


# ------------------------------------------------------------------ canonical values
def test_value_keys_follow_equals():
    canon = engine_module._canonical_value
    lin = conn(0, 80, attributes={"flag": True, "one": 1, "onef": 1.0, "nan": float("nan"), "list": [1], "s": "AbC"})
    win = conn(0, 80, endpoint=WIN, attributes={"s": "AbC"})
    assert canon(lin, "attributes.flag") != canon(lin, "attributes.one")          # True is not 1
    assert canon(lin, "attributes.one") == canon(lin, "attributes.onef")          # 1 and 1.0 are one value
    assert canon(lin, "attributes.nan") is engine_module._UNUSABLE
    assert canon(lin, "attributes.list") is engine_module._UNUSABLE
    assert canon(lin, "attributes.missing") is None
    assert canon(lin, "attributes.s") == ("s", "AbC") and canon(win, "attributes.s") == ("s", "abc")
    six_a = conn(0, 80, ip="2001:db8::1")
    six_b = conn(0, 80, ip="2001:DB8:0:0::1")
    assert canon(six_a, "network.dst_ip") == canon(six_b, "network.dst_ip")
    assert canon(conn(0, 80), "network.dst_port") == ("n", 80)


def test_unusable_values_are_counted_and_missing_ones_are_not(tmp_path):
    rule = small(tmp_path, distinct_field="attributes.port")
    engine, graph = setup([rule])
    feed(engine, graph, conn(0, 1, attributes={"port": [1, 2]}), conn(1, 2))
    assert counters(engine)["threshold_values_unusable"] == 1 and dict(engine.state_sizes())["threshold_keys"] == 0


# ------------------------------------------------------------------ limits and coverage counters
def test_thinning_bounds_the_witnesses_of_a_value(shipped):
    engine, graph = setup(shipped)
    feed(engine, graph, *[conn(i * 0.05, 80) for i in range(400)])
    assert dict(engine.state_sizes())["threshold_witnesses"] <= 5 and counters(engine)["threshold_witnesses_evicted"] == 0


@pytest.mark.parametrize("clock, label", [(True, "threshold_witnesses_evicted"), (False, "threshold_witnesses_expired")])
def test_future_dated_events_can_force_a_counted_removal(shipped, clock, label):
    kw = {"clock": (lambda: NOW)} if clock else {}
    engine, graph = setup(shipped, **kw)
    feed(engine, graph, *[conn(11 * i, 80) for i in range(6)])               # 0, 11, ..., 55 s: six separate witnesses
    found = counters(engine)
    assert found[label] == 1 and dict(engine.state_sizes())["threshold_witnesses"] == 5
    assert found["threshold_events_ahead"] == (5 if clock else 0)            # 11 s and later are > 2 s ahead of the clock


def test_a_witness_within_lateness_of_the_dead_line_is_still_needed(shipped):
    engine, graph = setup(shipped, clock=lambda: NOW)                        # watermark 0 s: the dead line is -12 s
    feed(engine, graph, conn(-11, 80), *[conn(10 + 11 * i, 80) for i in range(5)])
    found = counters(engine)
    assert found["threshold_witnesses_evicted"] == 1 and found["threshold_witnesses_expired"] == 0


def test_a_full_key_removes_a_value_and_says_which_kind(tmp_path):
    rule = small(tmp_path, min_distinct=3)
    engine, graph = setup([rule], limits=EngineLimits(max_values_per_key=3))
    results = feed(engine, graph, conn(0, 1), conn(1, 2), conn(2, 3), conn(3, 4))     # port 1 is still in the window
    assert counters(engine)["threshold_values_evicted"] == 1
    assert sorted(ports(repeats(results, "NX-LIN-002")[0])) == [2, 3, 4]    # the value seen least recently went
    feed(engine, graph, conn(60, 5))                                         # every old port is long gone
    assert counters(engine)["threshold_values_expired"] == 1


def test_a_full_key_table_removes_a_key_and_says_which_kind(tmp_path):
    rule = small(tmp_path)
    engine, graph = setup([rule], limits=EngineLimits(max_threshold_keys=2))
    feed(engine, graph, conn(0, 1, proc="a"), conn(1, 1, proc="b"), conn(1.5, 2, proc="a"), conn(2, 1, proc="c"))
    assert counters(engine)["threshold_keys_evicted"] == 1
    assert {k[1] for k in engine._threshold} == {f"{LIN}:a", f"{LIN}:c"}       # b was updated least recently
    feed(engine, graph, conn(60, 1, proc="d"))
    assert counters(engine)["threshold_keys_expired"] == 1 and dict(engine.state_sizes())["threshold_keys"] == 2


def test_a_late_key_is_found_dead_after_the_table_was_scanned(tmp_path):
    rule = small(tmp_path)
    engine, graph = setup([rule], limits=EngineLimits(max_threshold_keys=2))
    feed(engine, graph, conn(0, 1, proc="a"), conn(1, 1, proc="b"), conn(2, 1, proc="c"))   # a scan finds no dead key
    feed(engine, graph, conn(-30, 1, proc="d"))                              # late: stored although already dead
    assert counters(engine)["threshold_keys_evicted"] == 2
    feed(engine, graph, conn(3, 1, proc="e"))                                # removes d, not the live c
    assert counters(engine)["threshold_keys_expired"] == 1
    assert {k[1] for k in engine._threshold} == {f"{LIN}:c", f"{LIN}:e"}


# distinct_count is the window's count, not the number of bindings: a fresh match can differ from it.
def test_a_late_duplicate_trigger_is_an_extra_binding_not_an_extra_value(tmp_path):
    rule = small(tmp_path, min_distinct=3)
    engine, graph = setup([rule], limits=EngineLimits(max_suppression_entries=1))
    feed(engine, graph, conn(0, 1, proc="a"), conn(5, 2, proc="a"), conn(6, 3, proc="a"))
    feed(engine, graph, conn(0, 1, proc="b"), conn(1, 2, proc="b"), conn(2, 3, proc="b"))   # evicts a's entry
    dup = conn(4.5, 2, proc="a")                                             # port 2 again, older than its witness
    (match,) = matches(feed(engine, graph, dup), "NX-LIN-002")
    assert engine.stats().suppression_evicted == 2                          # b's, then a's again by the new match
    assert len(match.bindings) == 4 and match.distinct_count == 3 and sorted(ports(match)) == [1, 2, 2, 3]


def test_a_fresh_match_over_the_minimum_reports_the_full_count_when_truncated(tmp_path):
    rule = small(tmp_path, min_distinct=3)
    engine, graph = setup([rule], limits=EngineLimits(max_suppression_entries=1, max_threshold_bindings=4))
    feed(engine, graph, *[conn(i * 0.1, i, proc="a") for i in range(1, 7)])
    feed(engine, graph, *[conn(i * 0.1, i, proc="b") for i in range(1, 4)])   # evicts a's entry
    (match,) = matches(feed(engine, graph, conn(0.8, 7, proc="a")), "NX-LIN-002")
    assert len(match.bindings) == 4 and match.distinct_count == 7
    assert counters(engine)["threshold_bindings_truncated"] >= 1


def test_a_short_incident_window_gives_fresh_matches_whose_count_differs_from_the_bindings(tmp_path):
    def mutate(d: dict) -> None:
        d["threshold"].update(min_distinct=3, window_seconds=10)
        d["context"]["incident_window_seconds"] = 0.5
    rule = variant("NX-LIN-002", mutate, tmp_path)
    engine, graph = setup([rule])
    found = matches(feed(engine, graph, conn(0, 1), conn(5, 2), conn(6, 3), conn(7, 4)), "NX-LIN-002")
    assert [(m.distinct_count, len(m.bindings)) for m in found] == [(3, 3), (4, 4)]    # 4 > min_distinct, fresh
    # No capacity limit is involved: the late repeat of port 3 at 21.735 s lies between its witnesses at 20.365 s and
    # 24.381 s, so thinning drops it at once. Port 3 is then represented by 20.365 s and the trigger is bound as well.
    engine, graph = setup([rule], limits=EngineLimits(threshold_lateness_seconds=10, max_witnesses_per_value=7))
    stream = [conn(13.153, 5), conn(13.107, 4), conn(20.365, 3), conn(24.381, 3), conn(21.735, 3)]
    results = feed(engine, graph, *stream)
    assert [[(m.distinct_count, len(m.bindings)) for m in r.matches] for r in results] == [[], [], [(3, 3)], [], [(3, 4)]]
    late = results[-1].matches[0]
    assert set(late.bindings.values()) == {stream[0].event_id, stream[1].event_id, stream[2].event_id, stream[4].event_id}
    assert sum(counters(engine).values()) == 0                               # within the assumption, nothing lost


def test_truncated_evidence_still_proves_the_threshold(shipped):
    engine, graph = setup(shipped, limits=EngineLimits(max_threshold_bindings=16))
    events = scan(20)
    results = feed(engine, graph, *events)
    last = repeats(results, "NX-LIN-002")[-1]
    assert len(last.bindings) == 16 and events[-1].event_id in last.bindings.values()
    assert list(last.bindings.values()) == [e.event_id for e in events[-16:]]       # the most recent evidence is kept
    assert len(set(ports(last))) >= 15 and counters(engine)["threshold_bindings_truncated"] >= 1


# ------------------------------------------------------------------ startup
@pytest.mark.parametrize("change, limits, code", [
    ({"scope": "lineage(2)"}, {}, "threshold_scope_unsupported"),
    ({"group_by": "network.dst_port"}, {}, "threshold_never_fires"),
    ({}, {"max_threshold_bindings": 15}, "threshold_bindings_too_small"),
    ({}, {"threshold_lateness_seconds": 10}, "threshold_witness_capacity"),
    ({"window_seconds": 0.0004}, {}, "threshold_witness_capacity"),
])
def test_unsupported_threshold_configurations_fail_closed(tmp_path, change, limits, code):
    rule = variant("NX-LIN-002", lambda d: d["threshold"].update(change), tmp_path)
    engine = RuleEngine([rule], limits=EngineLimits(**limits))
    assert [(d.rule_id, d.code) for d in engine.disabled_rules] == [("NX-LIN-002", code)]
    assert engine.index_for("linux", "network_connect") == ()
    with pytest.raises(RuleEngineError):
        RuleEngine([rule], limits=EngineLimits(**limits), strict=True)


def test_threshold_state_never_exceeds_its_bounds_and_a_deliberate_fill_reaches_them(tmp_path):
    rule = small(tmp_path, min_distinct=3)
    limits = EngineLimits(max_threshold_keys=4, max_values_per_key=3)
    engine, graph = setup([rule], limits=limits, clock=lambda: NOW + timedelta(seconds=90))
    bounds = {k: v for k, v in engine.state_bounds().items() if k.startswith("threshold_")}
    assert bounds == {"threshold_keys": 4, "threshold_value_records": 12, "threshold_witnesses": 60}
    rng = random.Random(11)                                                  # adversarial: keys, values, disorder, skew
    for _ in range(3_000):
        feed(engine, graph, conn(rng.uniform(-30, 120), rng.randrange(1, 9), proc=f"p{rng.randrange(7)}",
                                 ip=rng.choice((TARGET, OTHER))))
        sizes = dict(engine.state_sizes())
        assert all(sizes[k] <= bounds[k] for k in bounds)
    engine, graph = setup([rule], limits=limits)
    feed(engine, graph, *[conn(11 * r + 0.01 * v, v, proc=f"p{k}") for r in range(5) for v in range(3) for k in range(4)])
    assert {k: v for k, v in engine.state_sizes().items() if k.startswith("threshold_")} == bounds


def test_the_witness_requirement_matches_the_proof():
    assert engine_module._witnesses_needed(10_000, 2_000) == 5                 # the shipped rules with the defaults
    assert engine_module._witnesses_needed(10_000, 0) == 3
    assert engine_module._witnesses_needed(10_000, 10_000) == 7
    assert engine_module._witnesses_needed(0, 2_000) is None


def test_limits_reject_an_oversized_witness_table():
    with pytest.raises(ValueError, match="max_witnesses_per_value"):
        EngineLimits(max_threshold_keys=100_000, max_values_per_key=50, max_witnesses_per_value=10)


# ------------------------------------------------------------------ exception safety and compatibility
def state(engine: RuleEngine) -> tuple:
    stats = engine.stats()
    return (dict(engine._threshold), engine._suppression.copy(), engine._seen.copy(), engine._newest_ms,
            {n: getattr(stats, n) for n in vars(stats) if n != "events_received"})


def test_a_failing_predicate_leaves_no_threshold_trace(shipped, monkeypatch):
    engine, graph = setup(shipped)
    events = scan(15)
    feed(engine, graph, *events[:-1])
    before = state(engine)
    where = shipped.get("NX-LIN-002").threshold.where
    real = engine_module.evaluate_where

    def failing(preds, event, **kw):
        if preds is where:
            raise RuntimeError("backend defect")
        return real(preds, event, **kw)

    monkeypatch.setattr(engine_module, "evaluate_where", failing)
    graph.apply(events[-1])
    with pytest.raises(RuntimeError):
        engine.evaluate(graph, events[-1])
    assert state(engine) == before
    monkeypatch.setattr(engine_module, "evaluate_where", real)
    assert len(matches([engine.evaluate(graph, events[-1])], "NX-LIN-002")) == 1


def test_a_failure_while_building_a_threshold_match_leaves_no_trace(shipped, monkeypatch):
    engine, graph = setup(shipped)
    events = scan(15)
    feed(engine, graph, *events[:-1])
    before = state(engine)
    real = engine_module.EngineMatch

    def flaky(*args, **kwargs):
        if kwargs.get("rule") is not None and kwargs["rule"].kind == "threshold":
            raise RuntimeError("defect while building")
        return real(*args, **kwargs)

    monkeypatch.setattr(engine_module, "EngineMatch", flaky)
    graph.apply(events[-1])
    with pytest.raises(RuntimeError):
        engine.evaluate(graph, events[-1])
    assert state(engine) == before
    monkeypatch.setattr(engine_module, "EngineMatch", real)
    assert len(matches([engine.evaluate(graph, events[-1])], "NX-LIN-002")) == 1


def test_single_sequence_and_threshold_rules_detect_on_one_stream(shipped):
    engine, graph = setup(shipped, WIN)
    ps = HostEvent.model_validate({
        "event_id": f"{WIN}:evt-{next(_ids):012x}", "endpoint_id": WIN, "os": "windows", "timestamp_utc": stamp(-1),
        "event_type": "process_start", "process_instance_id": f"{WIN}:scan", "pid": 77, "binary": (
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"),
        "command_line": "powershell.exe -ExecutionPolicy Bypass -File x.ps1"})
    stage = HostEvent.model_validate({
        "event_id": f"{WIN}:evt-{next(_ids):012x}", "endpoint_id": WIN, "os": "windows", "timestamp_utc": stamp(-0.5),
        "event_type": "file_access", "process_instance_id": f"{WIN}:scan", "pid": 77, "binary": ps.binary,
        "file": {"path": "C:\\Lab\\staging\\r.zip", "operation": "create"}})
    results = feed(engine, graph, ps, stage, *scan(15, endpoint=WIN, parent=None))
    assert {m.rule.id for r in results for m in r.matches} == {"NX-WIN-001", "NX-WIN-003"}


# ------------------------------------------------------------------ differential test against a brute-force oracle
def oracle_max(seen: list[tuple[int, Any]], t: int, window: int) -> int:
    """Largest number of distinct values in an inclusive window [x - W, x] that contains t, from every event."""
    ends = {t} | {p for p, _ in seen if t < p <= t + window}
    return max(len({v for p, v in seen if x - window <= p <= x}) for x in ends)


def random_stream(seed: int, disorder_ms: int, n: int = 160) -> list[HostEvent]:
    rng = random.Random(seed)
    stamped = []
    for _ in range(n):
        t = rng.randrange(0, 60_000)
        stamped.append((t + rng.randrange(0, disorder_ms + 1), t, rng.randrange(0, 9), rng.choice((TARGET, OTHER)),
                        rng.choice(("p0", "p1"))))
    stamped.sort(key=lambda item: item[0])                                  # arrival order: at most disorder_ms late
    return [conn(t / 1000, port, proc=proc, ip=ip) for _, t, port, ip, proc in stamped]


def differential(rule: Rule, events: list[HostEvent], **kw: Any) -> tuple[RuleEngine, list[tuple[str, int, int]]]:
    engine, graph = setup([rule], **kw)
    seen: dict[tuple[str, str], list[tuple[int, int]]] = defaultdict(list)
    misses = []
    window, need = 10_000, rule.threshold.min_distinct
    for event in events:
        (result,) = feed(engine, graph, event)
        t = engine_module._to_ms(engine_module.parse_utc(event.timestamp_utc))
        key = (event.process_instance_id, event.network.dst_ip)
        seen[key].append((t, event.network.dst_port))
        best = oracle_max(seen[key], t, window)
        found = [*result.matches, *result.suppressed]
        assert len(found) <= 1
        for detection in found:                                              # soundness: always
            bound = list(detection.events.values())
            assert detection.trigger_event_id == event.event_id and event in bound
            assert {(e.process_instance_id, e.network.dst_ip) for e in bound} == {key}
            stamps = [engine_module._to_ms(engine_module.parse_utc(e.timestamp_utc)) for e in bound]
            assert max(stamps) - min(stamps) <= window
            assert len({e.network.dst_port for e in bound}) >= need
        for detection in result.matches:
            assert detection.distinct_count <= best                        # never overstated
        if best >= need and not found:
            misses.append((event.event_id, best, t))
    return engine, misses


@pytest.mark.parametrize("seed", range(40))
def test_differential_within_the_lateness_assumption(tmp_path, seed):
    rule = small(tmp_path, min_distinct=4)
    engine, misses = differential(rule, random_stream(seed, disorder_ms=2_000))
    c = counters(engine)
    assert c["threshold_events_late"] == 0 and c["threshold_witnesses_evicted"] == 0
    assert c["threshold_values_evicted"] == 0 and c["threshold_keys_evicted"] == 0
    assert misses == []                                                      # no unexplained missed detection


@pytest.mark.parametrize("seed", range(40))
def test_differential_counts_exactly_within_the_assumption(tmp_path, seed):
    rule = small(tmp_path, min_distinct=4)
    engine, graph = setup([rule])
    seen: dict[tuple[str, str], list[tuple[int, int]]] = defaultdict(list)
    for event in random_stream(seed, disorder_ms=2_000):
        (result,) = feed(engine, graph, event)
        t = engine_module._to_ms(engine_module.parse_utc(event.timestamp_utc))
        key = (event.process_instance_id, event.network.dst_ip)
        seen[key].append((t, event.network.dst_port))
        for detection in result.matches:
            assert detection.distinct_count == oracle_max(seen[key], t, 10_000)


@pytest.mark.parametrize("seed", range(25))
def test_differential_outside_the_assumption_stays_sound_and_counts_its_losses(tmp_path, seed):
    rule = small(tmp_path, min_distinct=4)
    limits = EngineLimits(max_values_per_key=4, max_threshold_keys=3)
    engine, misses = differential(rule, random_stream(seed, disorder_ms=30_000), limits=limits)
    c = counters(engine)
    if misses:                                                               # a miss is always explained by a counter
        assert c["threshold_events_late"] + c["threshold_witnesses_evicted"] + c["threshold_values_evicted"] \
            + c["threshold_keys_evicted"] + c["threshold_witnesses_expired"] + c["threshold_values_expired"] \
            + c["threshold_keys_expired"] > 0


# ------------------------------------------------------------------ value capacity: 2 * min_distinct - 1 values
# Claim (engine docstring, "Threshold rules"): with every event within L of the watermark, L <= W / 2 and
# max_values_per_key >= 2 * (min_distinct - 1) + 1, a value is evicted only while a window of its key is already at the
# threshold and has been reported, so any detection the eviction costs comes within 2 * (W + L) of an earlier one of
# the same key (inside the incident window of the shipped rules, so it would only have been a repeat).
def capacity_stream(seed: int, live: bool, values: int, n: int = 200) -> list[tuple[int, int, int, int, int]]:
    """(arrival ms, event ms, value, process, address); every event within L = 2 s of the watermark."""
    rng = random.Random(seed)
    out, now, newest = [], 0, None
    for _ in range(n):
        now += rng.choice((0, 50, 200, 700, 1500, 3000))
        t = now + rng.randrange(-2_000, 2_001) if live else now - rng.randrange(0, 2_001)
        if not live:
            newest = t if newest is None else max(newest, t)
            t = max(t, newest - 2_000)
        out.append((now, t, rng.randrange(values), 0, rng.randrange(2)))        # one process, two groups
    return out


def first_detections_lost(rule: Rule, v_limit: int, items, live: bool) -> tuple[list[int], int]:
    clock = [NOW]
    engine, graph = setup([rule], limits=EngineLimits(max_values_per_key=v_limit),
                          **({"clock": lambda: clock[0]} if live else {}))
    seen: dict[tuple[str, str], list[tuple[int, int]]] = defaultdict(list)
    last: dict[tuple[str, str], int] = {}
    lost = []
    for now, t, v, p, i in items:
        clock[0] = NOW + timedelta(milliseconds=now)
        event = conn(t / 1000, 9000 + v, proc=f"p{p}", ip=f"10.0.0.{i}")
        (result,) = feed(engine, graph, event)
        key = (event.process_instance_id, event.network.dst_ip)
        seen[key].append((t, v))
        found = [*result.matches, *result.suppressed]
        for detection in found:
            last[key] = max(last.get(key, t), engine_module._to_ms(detection.matched_at))
        if oracle_max(seen[key], t, 10_000) >= rule.threshold.min_distinct and not found:
            if key not in last or last[key] < t - 2 * (10_000 + 2_000):
                lost.append(t)
    c = counters(engine)
    assert c["threshold_events_late"] == 0 and c["threshold_events_ahead"] == 0     # within the assumption
    return lost, c["threshold_values_evicted"]


@pytest.mark.parametrize("live", [False, True])
def test_at_the_value_bound_an_eviction_never_costs_a_first_detection(tmp_path, live):
    rule = small(tmp_path, min_distinct=4)
    evicted = 0
    for seed in range(60):                                                   # repeats, disorder, future dates, groups
        lost, count = first_detections_lost(rule, 7, capacity_stream(seed, live, values=12), live)
        assert lost == []
        evicted += count
    assert evicted > 1_000                                                   # the bound was actually exercised


@pytest.mark.parametrize("v_limit, detected", [(6, False), (11, True)])
def test_below_the_value_bound_an_eviction_can_cost_a_first_detection(tmp_path, v_limit, detected):
    rule = small(tmp_path, min_distinct=6)
    clock = [NOW]
    engine, graph = setup([rule], limits=EngineLimits(max_values_per_key=v_limit), clock=lambda: clock[0])
    stream = [(0, 0.925, 10), (2_400, 2.352, 1), (5_400, 7.182, 6), (5_400, 4.381, 17), (8_400, 9.484, 15),
              (11_400, 12.520, 9), (11_450, 9.572, 13)]                     # 9 at 12.52 s is ahead of the clock
    results = []
    for now, t, port in stream:
        clock[0] = NOW + timedelta(milliseconds=now)
        results += feed(engine, graph, conn(t, port))
    # [-0.428, 9.572] holds six ports. With 6 values the seventh evicts port 10 at 0.925 s, still live: lost and counted.
    assert bool(matches(results, "NX-LIN-002")) is detected
    assert counters(engine)["threshold_values_evicted"] == (0 if detected else 1)
    assert counters(engine)["threshold_events_ahead"] == 0


def test_default_limits_keep_evidence_under_the_incident_cap_and_count_value_evictions(shipped):
    limits = EngineLimits()
    assert limits.max_values_per_key + 1 <= limits.max_threshold_bindings <= 200    # one witness per value + trigger
    engine, graph = setup(shipped, strict=True)
    assert [d.rule_id for d in engine.disabled_rules] == []
    results = feed(engine, graph, *scan(100, step=0.03))                  # 100 ports in 3 s: past max_values_per_key
    found = matches(results, "NX-LIN-002") + repeats(results, "NX-LIN-002")
    assert len(matches(results, "NX-LIN-002")) == 1
    assert max(len(d.bindings) for d in found) == limits.max_values_per_key   # in order the trigger is its value's witness
    c = counters(engine)
    assert c["threshold_bindings_truncated"] == 0 and c["threshold_values_evicted"] == 100 - limits.max_values_per_key
    sizes = dict(engine.state_sizes())
    assert all(sizes[k] <= v for k, v in engine.state_bounds().items() if k.startswith("threshold_"))
