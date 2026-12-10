"""A4b-B suppression-record PRODUCER (interface revision 3): canonical digest, structured identity, content-checked evidence,
bounded accounting. The lab file writer and the M7 reader are not tested here; the golden vectors are shared with them.

Real suppressed matches come from the real engine through ``Pipe``; nothing here builds a record dictionary by hand.
"""
from __future__ import annotations

import dataclasses
import json
import logging
from datetime import timedelta
from pathlib import Path

import pytest
from nexus_contracts import HostEvent
from nexus_endpoint_core import EngineResult, SuppressedMatch, recorder as rec
from nexus_endpoint_core.incident import BuilderStats, IncidentBuilder, IncidentBuilderError, IncidentLimits, MAX_EVIDENCE, _canonical
from test_incident_a4a import LIN, NOW, Pipe, l1, lin, scan
from test_incident_a4b_b import (_repeat_with_a_foreign_event, fam, orphan_pipe, sh_start, shipped,  # noqa: F401 (fixture)
                                 threshold_pipe)

VECTORS = json.loads((Path(__file__).parent / "data" / "recorder_golden_vectors.json").read_text(encoding="utf-8"))
SHA_A = "a" * 64


def recording(shipped, records: int = 1000, **builder):                       # noqa: F811
    return threshold_pipe(shipped, limits=IncidentLimits(max_suppression_records=records), **builder)


def published(pending) -> dict[str, dict]:
    """event id -> the event exactly as the frozen version's bytes publish it."""
    return {item["event_id"]: item["event"] for item in json.loads(pending.document)["evidence"]}


def repeat_of_a_match(pipe: Pipe) -> SuppressedMatch:
    """A suppressed match whose bound events are all already matched in the incident (a 'duplicate' repeat)."""
    (match,) = pipe.matches()
    return SuppressedMatch(rule=match.rule, root_process_instance_id=match.root_process_instance_id, matched_at=match.matched_at,
                           trigger_event_id=match.trigger_event_id, bindings=dict(match.bindings), events=dict(match.events),
                           match=match)


# ================================================================== canonical digest and golden vectors
@pytest.mark.parametrize("vector", VECTORS["positive"], ids=lambda v: v["name"])
def test_golden_vectors_give_the_fixed_canonical_text_and_digest(vector):
    assert rec.canonical_text(vector["event"]) == vector["canonical_json"]
    assert rec.event_digest(vector["event"]) == vector["sha256"] and rec.digest_matches(vector["event"], vector["sha256"])


def test_the_real_host_event_vector_is_the_published_normalization():
    vector = next(v for v in VECTORS["positive"] if v["name"] == "real_host_event_from_fixture")
    event = HostEvent.model_validate(vector["host_event_input"])
    assert rec.normalize_event(event) == vector["event"] and rec.event_digest(event) == vector["sha256"]


@pytest.mark.parametrize("vector", VECTORS["negative"], ids=lambda v: v["name"])
def test_non_finite_numbers_and_invalid_unicode_are_rejected(vector):
    with pytest.raises(rec.RecorderError):
        rec.event_digest(json.loads(vector["raw_json"]))                      # Python's loader accepts NaN and lone surrogates


@pytest.mark.parametrize("vector", VECTORS["mismatch"], ids=lambda v: v["name"])
def test_a_digest_that_does_not_match_the_content_is_never_accepted(vector):
    assert rec.digest_matches(vector["event"], vector["claimed_sha256"]) is vector["expect_match"]


def test_the_recorder_canonical_form_is_not_the_publication_canonicalizer():
    """The builder's ``_canonical`` (publication fingerprints) is left unchanged and accepts NaN; the recorder's does not."""
    assert _canonical({"x": float("nan")}) == b'{"x":NaN}'
    with pytest.raises(rec.RecorderError):
        rec.canonical_bytes({"x": float("nan")})
    plain = {"a": [1, 2.5], "b": "x"}
    assert _canonical(plain) == rec.canonical_bytes(plain)                  # identical where both are defined (finite, valid text)


def test_a_non_finite_attribute_cannot_reach_the_digest_through_a_host_event():
    """pydantic's JSON-mode dump turns NaN into null, in the digest and in the published document alike, so the two stay
    consistent; ``allow_nan=False`` is the guard for any other mapping (the negative golden vectors)."""
    event = scan(2, 1)[0]
    with_nan = event.model_copy(update={"attributes": {"v": float("nan")}})
    with_none = event.model_copy(update={"attributes": {"v": None}})
    assert rec.normalize_event(with_nan)["attributes"] == {"v": None}
    assert rec.event_digest(with_nan) == rec.event_digest(with_none)


def test_producer_metadata_is_never_invented():
    good = "0123456789abcdef0123456789abcdef01234567"
    assert rec.producer_metadata({"NEXUS_GIT_SHA": good})["git_sha"] == good
    for bad in ("", "abc", good.upper() + "0", "g" * 40, good[:-1]):
        assert rec.producer_metadata({"NEXUS_GIT_SHA": bad})["git_sha"] == "unknown"
    assert rec.producer_metadata({})["git_sha"] == "unknown"
    meta = rec.producer_metadata({})
    assert set(meta) == {"package", "version", "git_sha"} and meta["package"] == "nexus_endpoint_core" and meta["version"]


# ================================================================== structured occurrence identity
BASE_ID = dict(endpoint_id="e", rule_id="NX-LIN-002", rule_version="1.0", root_process_instance_id="e:r",
               counting_process_instance_id="e:c", trigger_event_id="e:evt-1", matched_at_utc="2026-11-15T10:00:01.000Z",
               bindings={"hit_001": "e:evt-1", "hit_002": "e:evt-2"})


def test_the_identity_is_full_length_and_independent_of_binding_order():
    ident = rec.occurrence_identity(**BASE_ID)
    assert len(ident) == 64 and ident == ident.lower()
    assert ident == rec.occurrence_identity(**{**BASE_ID, "bindings": dict(reversed(list(BASE_ID["bindings"].items())))})


@pytest.mark.parametrize("change", [
    {"endpoint_id": "e2"}, {"rule_version": "1.1"}, {"root_process_instance_id": "e:r2"}, {"counting_process_instance_id": None},
    {"trigger_event_id": "e:evt-2"}, {"matched_at_utc": "2026-11-15T10:00:01.001Z"}, {"bindings": {"hit_001": "e:evt-1"}},
    # values chosen so that a delimiter-joined text ("|", ",", "=") would be identical
    {"rule_id": "NX-LIN-002|e:r", "root_process_instance_id": "e:c"},
    {"bindings": {"hit_001": "e:evt-1,hit_002=e:evt-2"}},
    {"bindings": {"hit_001=e:evt-1,hit_002": "e:evt-2"}},
], ids=lambda c: "-".join(c))
def test_no_field_can_forge_another_fields_boundary(change):
    assert rec.occurrence_identity(**{**BASE_ID, **change}) != rec.occurrence_identity(**BASE_ID)


def test_two_delimiter_lookalike_detections_have_two_ids():
    a = rec.occurrence_identity(**{**BASE_ID, "bindings": {"a": "x,b=y"}})
    b = rec.occurrence_identity(**{**BASE_ID, "bindings": {"a": "x", "b": "y"}})
    assert a != b


# ================================================================== digests equal the published representation
def test_bound_event_digests_equal_the_digest_of_the_published_event(shipped):  # noqa: F811
    pipe = recording(shipped)
    pipe.feed(*scan(2, 4))
    (pending,) = pipe.builder.flush()
    pub = published(pending)
    records = pipe.builder.drain_suppression_records()
    assert len(records) == 4
    by_trigger = {s.trigger_event_id: s for r in pipe.results for s in r.suppressed}
    for record in records:
        assert record.evidence == "complete"
        for step, event_id, sha in record.bound_events:
            assert sha == rec.event_digest(pub[event_id]) and rec.digest_matches(pub[event_id], sha)
            assert dict(record.bindings)[step] == event_id
            assert sha == rec.event_digest(by_trigger[record.trigger_event_id].events[step])     # the engine's own HostEvent


def test_a_record_carries_digests_not_events(shipped):  # noqa: F811
    pipe = recording(shipped)
    pipe.feed(*scan(2, 2))
    pipe.builder.flush()
    for record in pipe.builder.drain_suppression_records():
        flat = json.dumps(record.to_record(rec.producer_metadata({})), sort_keys=True)
        assert '"event"' not in flat and all(len(sha) == 64 for _, _, sha in record.bound_events)
        assert not any(isinstance(v, HostEvent) for v in dataclasses.astuple(record))


# ================================================================== serialization of a real record
RECORD_KEYS = {"record_format_version", "occurrence_id", "producer", "endpoint_id", "os", "rule_id", "rule_version",
               "root_process_instance_id", "counting_process_instance_id", "trigger_event_id", "matched_at_utc", "bindings",
               "bound_events", "disposition", "reason", "incident_id", "incident_version", "evidence", "already_represented"}


def test_a_real_record_serializes_with_every_agreed_field(shipped):  # noqa: F811
    pipe = recording(shipped)
    pipe.feed(*scan(2, 2))
    (pending,) = pipe.builder.flush()
    producer = rec.producer_metadata({})
    for record in pipe.builder.drain_suppression_records():
        d = record.to_record(producer)
        assert set(d) == RECORD_KEYS and d["record_format_version"] == "1.0" and d["producer"] == producer
        assert (d["endpoint_id"], d["os"], d["rule_id"], d["rule_version"]) == (LIN, "linux", "NX-LIN-002", "1.0")
        assert d["root_process_instance_id"] == f"{LIN}:sh" and d["counting_process_instance_id"] == f"{LIN}:scan"
        assert d["occurrence_id"] == record.occurrence_id and len(d["occurrence_id"]) == 64
        assert (d["incident_id"], d["incident_version"], d["evidence"], d["already_represented"]) == \
               (pending.incident_id, 1, "complete", False)
        assert set(d["bound_events"]) == set(d["bindings"]) and d["matched_at_utc"] == record.matched_at
        assert all(set(v) == {"event_id", "event_sha256"} and v["event_id"] == d["bindings"][k]
                   for k, v in d["bound_events"].items())
        assert json.loads(json.dumps(d, allow_nan=False, ensure_ascii=False)) == d


def test_a_single_or_sequence_rule_has_no_counting_process(shipped):  # noqa: F811
    pipe = Pipe(shipped, limits=IncidentLimits(max_suppression_records=10))
    pipe.feed(sh_start(), fam(1, "f1", 1))
    again = repeat_of_a_match(pipe)
    pipe.builder.process(pipe.graph, again.events["bin"], EngineResult((), (again,)))
    pipe.builder.flush()
    (record,) = pipe.builder.drain_suppression_records()
    assert record.counting_process_instance_id is None and record.to_record({})["counting_process_instance_id"] is None


# ================================================================== the six dispositions, from real runs
def _bare(repeat: SuppressedMatch) -> SuppressedMatch:
    return SuppressedMatch(rule=repeat.rule, root_process_instance_id=repeat.root_process_instance_id, matched_at=repeat.matched_at,
                           trigger_event_id=repeat.trigger_event_id, bindings=dict(repeat.bindings), events=dict(repeat.events))


def test_all_six_dispositions_are_produced_by_real_suppressed_matches(shipped):  # noqa: F811
    seen = {}
    pipe = recording(shipped, strict=False)                                           # merged
    pipe.feed(*scan(2, 1))
    pipe.builder.flush()
    seen["merged"] = pipe.builder.drain_suppression_records()
    pipe = recording(shipped, strict=False)                                           # duplicate: every bound event is already matched
    dup = repeat_of_a_match(pipe)
    pipe.builder.process(pipe.graph, dup.events["hit_015"], EngineResult((), (dup,)))
    pipe.builder.flush()
    seen["duplicate"] = pipe.builder.drain_suppression_records()
    pipe = orphan_pipe(shipped, strict=False, limits=IncidentLimits(max_suppression_records=10))      # promoted
    pipe.feed(*scan(2, 1))
    pipe.builder.flush()
    seen["promoted"] = pipe.builder.drain_suppression_records()
    pipe = recording(shipped, 10, strict=False)                                       # rejected: tampered metadata
    event = scan(2, 1)[0]
    pipe.graph.apply(event)
    (bad,) = pipe.engine.evaluate(pipe.graph, event).suppressed
    object.__setattr__(bad.match, "distinct_count", 1)
    pipe.builder.process(pipe.graph, event, EngineResult((), (bad,)))
    seen["rejected"] = pipe.builder.drain_suppression_records()
    # dropped_capacity: the only incident slot is taken by another root, so the orphans find no room
    full = orphan_pipe(shipped, strict=False, limits=IncidentLimits(max_incidents=1, max_suppression_records=10))
    full.feed(*l1())
    full.feed(*scan(2, 2, step=0.01))
    seen["dropped_capacity"] = full.builder.drain_suppression_records()
    pipe = recording(shipped, 10, strict=False)                                       # unsupported: no EngineMatch
    pipe.feed(*scan(2, 1))
    pipe.builder.drain_suppression_records()
    event = scan(9, 1)[0]
    pipe.graph.apply(event)
    (real,) = pipe.engine.evaluate(pipe.graph, event).suppressed
    pipe.builder.process(pipe.graph, event, EngineResult((), (_bare(real),)))
    seen["unsupported"] = pipe.builder.drain_suppression_records()
    for name, records in seen.items():
        assert records and {r.disposition for r in records} == {name}, name
        for r in records:
            d = r.to_record(rec.producer_metadata({}))
            assert d["disposition"] == name and len(d["occurrence_id"]) == 64
            if name in ("rejected", "unsupported"):
                assert d["reason"] and d["incident_id"] is None and d["evidence"] is None
    assert seen["duplicate"][0].already_represented is True and seen["merged"][0].already_represented is False


# ================================================================== evidence: complete, partial, none, unresolved
def test_a_version_that_is_not_frozen_yet_leaves_the_record_unresolved_and_counted(shipped):  # noqa: F811
    pipe = recording(shipped)
    pipe.feed(*scan(2, 3))
    assert pipe.builder.drain_suppression_records() == () and pipe.builder.pending_suppression_records() == 3
    pipe.builder.flush()
    assert pipe.builder.pending_suppression_records() == 0 and len(pipe.builder.drain_suppression_records()) == 3


def test_evidence_is_partial_or_none_when_the_frozen_version_lacks_bound_events(shipped):  # noqa: F811
    pipe = recording(shipped)
    for r in range(8):                                                       # far more repeat events than an incident holds
        pipe.feed(*scan(2 + r, 30, step=0.03))
    (pending,) = pipe.builder.flush()
    pub = published(pending)
    states = set()
    for record in pipe.builder.drain_suppression_records():
        present = sum(1 for _, e, sha in record.bound_events if e in pub and rec.digest_matches(pub[e], sha))
        expected = "complete" if present == len(record.bound_events) else "partial" if present else "none"
        assert record.evidence == expected and record.incident_version == 1
        states.add(record.evidence)
    assert "complete" in states and states & {"partial", "none"}


def test_completeness_is_by_content_not_by_event_id(shipped, monkeypatch):  # noqa: F811
    """The frozen version holds an event with the same id but another digest: it is not 'present'."""
    pipe = recording(shipped)
    pipe.feed(*scan(2, 3))
    real = IncidentBuilder._frozen_digests

    def altered(document):
        digests = real(document)
        digests[sorted(digests)[-1]] = SHA_A
        return digests
    monkeypatch.setattr(IncidentBuilder, "_frozen_digests", staticmethod(altered))
    (pending,) = pipe.builder.flush()
    victim = sorted(published(pending))[-1]
    records = pipe.builder.drain_suppression_records()
    hit = [r for r in records if any(e == victim for _, e, _ in r.bound_events)]
    assert hit and all(r.evidence == "partial" for r in hit)
    assert all(r.evidence == "complete" for r in records if r not in hit)


def test_an_event_that_cannot_be_hashed_in_the_frozen_version_is_not_present(shipped, monkeypatch):  # noqa: F811
    pipe = recording(shipped)
    pipe.feed(*scan(2, 1))
    monkeypatch.setattr(IncidentBuilder, "_frozen_digests",
                        staticmethod(lambda document: {e["event_id"]: None for e in document["evidence"]}))
    pipe.builder.flush()
    (record,) = pipe.builder.drain_suppression_records()
    assert record.evidence == "none" and record.incident_version == 1


# ================================================================== association with the exact frozen version
def test_an_existing_acknowledged_version_is_used_when_no_new_version_is_needed(shipped):  # noqa: F811
    pipe = recording(shipped)
    dup = repeat_of_a_match(pipe)
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    frozen = pipe.builder.stats().versions_frozen
    pipe.builder.process(pipe.graph, dup.events["hit_015"], EngineResult((), (dup,)))
    assert pipe.builder.flush() == ()                                        # nothing changed: no artificial version
    (record,) = pipe.builder.drain_suppression_records()
    assert (record.incident_id, record.incident_version, record.evidence, record.already_represented) == \
           (v1.incident_id, 1, "complete", True)
    assert pipe.builder.stats().versions_frozen == frozen


def test_a_new_frozen_version_is_named_when_the_occurrence_changed_the_content(shipped):  # noqa: F811
    pipe = recording(shipped)
    (v1,) = pipe.builder.flush()
    pipe.builder.ack(v1)
    pipe.feed(*scan(2, 2))
    (v2,) = pipe.builder.flush()
    records = pipe.builder.drain_suppression_records()
    assert {(r.incident_id, r.incident_version, r.evidence) for r in records} == {(v2.incident_id, 2, "complete")}


def test_a_pending_version_is_immutable_and_a_record_names_the_version_that_was_checked(shipped):  # noqa: F811
    pipe = recording(shipped)
    pipe.feed(*scan(2, 3))
    (v1,) = pipe.builder.flush()                                             # frozen, NOT acknowledged
    bytes_v1 = v1.document
    first = {r.occurrence_id: r for r in pipe.builder.drain_suppression_records()}
    assert {r.incident_version for r in first.values()} == {1} and {r.evidence for r in first.values()} == {"complete"}
    for r in range(8):                                                       # more context than an incident holds, while v1 waits
        pipe.feed(*scan(10 + r, 30, step=0.03))
    (same,) = pipe.builder.flush()
    assert same is v1 and same.document == bytes_v1                          # the pending version is returned unchanged
    assert pipe.builder.drain_suppression_records() == () and pipe.builder.pending_suppression_records() > 0
    pipe.builder.ack(v1)
    (v2,) = pipe.builder.flush()
    later = pipe.builder.drain_suppression_records()
    assert later and {r.incident_version for r in later} == {2}
    assert {r.evidence for r in later} & {"partial", "none"}                 # the cap evicted context: checked against v2, not v1
    assert all(r.incident_version == 1 and r.evidence == "complete" for r in first.values())     # earlier claims name v1
    assert v1.document == bytes_v1 and v2.version == 2


# ================================================================== bounded identity, deduplication and accounting
def test_deduplication_is_bounded_by_the_buffer_and_a_late_reprocessing_makes_another_record(shipped):  # noqa: F811
    pipe = recording(shipped, 100)
    pipe.feed(*scan(2, 1))
    repeat = pipe.results[-1].suppressed[0]
    trigger = scan(9, 1)[0]
    pipe.builder.process(pipe.graph, trigger, EngineResult((), (repeat,)))   # inside the horizon: still one record
    (v1,) = pipe.builder.flush()
    (first,) = pipe.builder.drain_suppression_records()
    pipe.builder.ack(v1)
    pipe.builder.process(pipe.graph, trigger, EngineResult((), (repeat,)))   # beyond it (already drained): another record
    pipe.builder.flush()
    (second,) = pipe.builder.drain_suppression_records()
    assert first.occurrence_id == second.occurrence_id                       # fail-closed v1 limitation: the reader sees two lines
    # nothing promises they are identical: disposition, evidence and version are what each handling observed
    assert (first.disposition, second.disposition) == ("merged", "duplicate")


def test_overflow_cleanup_and_the_three_states_never_overlap(shipped):  # noqa: F811
    pipe = recording(shipped, 3)
    pipe.feed(*scan(2, 10))
    assert pipe.builder.stats().suppression_records_lost == 7 and pipe.builder.pending_suppression_records() == 3
    assert dict(pipe.builder.retained_sizes())["occurrences_waiting"] == 3
    pipe.builder.flush()
    written = pipe.builder.drain_suppression_records()
    assert len(written) == 3 and pipe.builder.pending_suppression_records() == 0
    assert dict(pipe.builder.retained_sizes())["occurrences_waiting"] == 0
    pipe.feed(*scan(3, 2))
    stats = pipe.builder.stats()
    assert stats.repeats_merged == 12 == stats.suppression_records_lost + len(written) + pipe.builder.pending_suppression_records()
    assert stats.suppression_records_unrecordable == 0


def test_waiting_state_stays_inside_the_declared_bounds(shipped):  # noqa: F811
    pipe = recording(shipped, 5)
    for r in range(30):
        pipe.feed(*scan(2 + r, 30, step=0.03))
        if r % 7 == 0:
            for pending in pipe.builder.flush():
                pipe.builder.ack(pending)
    sizes, bounds = pipe.builder.retained_sizes(), pipe.builder.retained_bounds()
    assert all(sizes[k] <= bounds[k] for k in sizes) and sizes["frozen_digests"] > 0
    assert bounds["occurrence_event_ids"] == 5 * pipe.builder._record_binding_cap <= 5 * MAX_EVIDENCE
    off = threshold_pipe(shipped)
    off.feed(*scan(2, 5))
    off.builder.flush()
    assert dict(off.builder.retained_sizes())["frozen_digests"] == 0 and off.builder.retained_bounds()["frozen_digests"] == 0


def test_a_record_that_cannot_be_kept_faithfully_is_counted_and_never_truncated(shipped, monkeypatch):  # noqa: F811
    pipe = recording(shipped, 10)
    monkeypatch.setattr(rec, "MAX_RECORD_TEXT", 10)                          # every identifier is now 'too long'
    pipe.feed(*scan(2, 3))
    stats = pipe.builder.stats()
    assert (stats.suppression_records_lost, stats.suppression_records_unrecordable, stats.repeats_merged) == (3, 3, 3)
    assert pipe.builder.pending_suppression_records() == 0 and dict(pipe.builder.retained_sizes())["occurrences_waiting"] == 0
    pipe.builder.flush()
    assert pipe.builder.drain_suppression_records() == ()


def test_an_unhashable_bound_event_costs_a_counted_record_not_the_detection(shipped):  # noqa: F811
    pipe = recording(shipped, 10, strict=False)
    event = scan(2, 1)[0]
    pipe.graph.apply(event)
    (real,) = pipe.engine.evaluate(pipe.graph, event).suppressed
    step = next(k for k, e in real.events.items() if e.event_id == event.event_id)
    odd = event.model_copy(update={"attributes": {"v": "\ud800"}})           # not valid Unicode text
    inner = dataclasses.replace(real.match, events={**real.match.events, step: odd})
    forged = SuppressedMatch(rule=real.rule, root_process_instance_id=real.root_process_instance_id, matched_at=real.matched_at,
                             trigger_event_id=real.trigger_event_id, bindings=dict(real.bindings),
                             events={**real.events, step: odd}, match=inner)
    pipe.builder.process(pipe.graph, event, EngineResult((), (forged,)))
    stats = pipe.builder.stats()
    assert stats.suppression_records_unrecordable == 1 and stats.suppression_records_lost == 1
    assert pipe.builder.drain_suppression_records() == () and pipe.builder.pending_suppression_records() == 0


def test_a_refused_strict_call_is_outside_recording_scope(shipped):  # noqa: F811
    pipe = recording(shipped, 10)
    event, real, forged = _repeat_with_a_foreign_event(pipe)
    with pytest.raises(IncidentBuilderError):
        pipe.builder.process(pipe.graph, event, EngineResult((), (forged,)))
    stats = pipe.builder.stats()
    assert stats.suppression_records_lost == 0 and pipe.builder.pending_suppression_records() == 0
    assert pipe.builder.drain_suppression_records() == ()                    # nothing was handled, so nothing is recorded
    pipe.builder.process(pipe.graph, event, EngineResult((), (real,)))       # the caller's retry is what gets recorded
    pipe.builder.flush()
    assert len(pipe.builder.drain_suppression_records()) == 1


# ================================================================== PR #25 review (Omar): coverage and confidentiality
def test_acking_the_closed_version_resolves_a_record_that_waited_for_it(shipped):  # noqa: F811
    """A repeat handled after the closed version was frozen, but before it was acknowledged, waits; the acknowledgement
    that releases the incident must resolve it (without it the record would wait forever)."""
    now = [NOW]
    pipe = Pipe(shipped, strict=False, clock=lambda: now[0], limits=IncidentLimits(max_suppression_records=1000))
    pipe.feed(sh_start(), lin("process_start", "scan", 0.5, parent="sh", binary="/usr/bin/python3"), *scan(1, 15))
    for r in range(8):                                                        # fill the incident to its evidence cap
        pipe.feed(*scan(2 + r, 30, step=0.03))
    for pending in pipe.builder.flush():
        pipe.builder.ack(pending)
    pipe.builder.drain_suppression_records()
    now[0] = NOW + timedelta(days=1)                                          # idle: the clock closes the incident
    (closed,) = pipe.builder.flush()
    assert closed.status == "closed"                                          # frozen, not acknowledged
    pipe.feed(*scan(9.9, 1))                                                  # one more repeat in the window: it waits
    assert pipe.builder.pending_suppression_records() == 1
    pipe.builder.ack(closed)
    assert pipe.builder.pending_suppression_records() == 0                    # resolved by the ack, not stuck
    (record,) = pipe.builder.drain_suppression_records()
    assert record.incident_version == closed.version and record.evidence is not None
    assert pipe.builder.stats().suppression_records_lost == 0


def test_a_diagnostic_reason_is_at_most_500_characters(shipped, monkeypatch):  # noqa: F811
    from nexus_endpoint_core import incident as inc
    pipe = recording(shipped, 10, strict=False)
    event = scan(2, 1)[0]
    pipe.graph.apply(event)
    (real,) = pipe.engine.evaluate(pipe.graph, event).suppressed

    def refuse(*args, **kwargs):
        raise inc._Unrepresentable("x" * 5000)

    monkeypatch.setattr(IncidentBuilder, "_admit_repeat", refuse)
    pipe.builder.process(pipe.graph, event, EngineResult((), (real,)))
    (record,) = pipe.builder.drain_suppression_records()
    assert record.disposition == "rejected" and record.reason == "x" * 500


SECRET = "--token=SECRET123"


@pytest.mark.parametrize("where", ["new process node", "whole incident"])
def test_a_rejection_never_puts_incident_content_in_a_reason_or_a_log_record(shipped, caplog, where):  # noqa: F811
    """The repr of a UnicodeEncodeError carries the whole text that was being encoded (published incident content,
    here a secret on a command line): neither a record's reason nor any log record may hold it."""
    pipe = Pipe(shipped, strict=False, limits=IncidentLimits(max_suppression_records=10))
    if where == "new process node":
        pipe.feed(sh_start(), fam(1, "f1", 1))
        event = fam(1, "f1b", 2)
        pipe.graph.apply(event)
        pipe.graph.get(f"{LIN}:f1b").command_line = f"{SECRET} bad\ud800"
        result = pipe.engine.evaluate(pipe.graph, event)
    else:                                  # a lone surrogate in the shell's path: the whole incident cannot be encoded
        pipe.feed(lin("process_start", "sh", 0.0, binary=f"/bin/sh{SECRET}\ud800"),
                  lin("process_start", "scan", 0.5, parent="sh", binary="/usr/bin/python3"), *scan(1, 15))
        event = scan(2, 1)[0]
        pipe.graph.apply(event)
        result = pipe.engine.evaluate(pipe.graph, event)
    assert result.suppressed
    with caplog.at_level(logging.DEBUG):
        pipe.builder.process(pipe.graph, event, result)
        pipe.builder.flush()
    records = pipe.builder.drain_suppression_records()
    rejected = [r for r in records if r.disposition == "rejected"]
    assert rejected, where
    assert all("UnicodeEncodeError" in r.reason and "U+D800" in r.reason for r in rejected)
    texts = [r.reason or "" for r in records] + [m.getMessage() for m in caplog.records]
    assert any("rejected" in t for t in texts)                                # the log record exists and is checked
    for text in texts:
        assert SECRET not in text and '"confidence"' not in text and "dst_ip" not in text, text


def test_a_drain_interrupted_before_it_replaces_the_buffer_loses_nothing(shipped, monkeypatch):  # noqa: F811
    pipe = recording(shipped, 100, strict=False)
    for r in range(3):
        pipe.feed(*scan(2 + r, 4))
    pipe.builder.flush()
    n = len(pipe.builder._occ)
    lost = pipe.builder.stats().suppression_records_lost
    assert n >= 3

    class Boom(BaseException):
        pass

    def interrupted(*args, **kwargs):                                          # the single replacement is interrupted
        raise Boom

    monkeypatch.setattr("nexus_endpoint_core.incident.OrderedDict", interrupted)
    with pytest.raises(Boom):
        pipe.builder.drain_suppression_records()
    monkeypatch.undo()
    assert len(pipe.builder._occ) == n and pipe.builder.stats().suppression_records_lost == lost
    assert len(pipe.builder.drain_suppression_records()) == n


# ================================================================== recording changes nothing else
RECORDER_COUNTERS = {"suppression_records_lost", "suppression_records_unrecordable"}


def _stream():
    """One fixed event list (event ids come from a global counter), so every run sees the same input."""
    head = [sh_start(), lin("process_start", "scan", 0.5, parent="sh", binary="/usr/bin/python3"), *scan(1, 15)]
    steps = [scan(2 + step, 12, step=0.05) + ([fam(1, "f1", 6), fam(2, "f2", 7), fam(3, "f3", 8)] if step == 2 else [])
             for step in range(6)]
    return head, steps


def _run_stream(shipped, records: int, stream):
    head, steps = stream
    pipe = Pipe(shipped, limits=IncidentLimits(max_suppression_records=records, max_rule_matches=2))
    pipe.feed(*head)
    out = []
    for step, events in enumerate(steps):
        pipe.feed(*events)                                                    # a rollover happens on the way
        for pending in pipe.builder.flush():
            out.append((pending.incident_id, pending.version, pending.document, pending.fingerprint))
            if step % 2 == 0:
                pipe.builder.ack(pending)
        pipe.builder.drain_suppression_records()
    candidates = {i: pipe.builder.response_candidates(i) for i in pipe.builder.incident_ids()}
    stats = {k: v for k, v in dataclasses.asdict(pipe.builder.stats()).items() if k not in RECORDER_COUNTERS}
    return out, candidates, stats, pipe.builder.incident_ids()


def test_enabled_and_disabled_recording_produce_identical_incident_semantics(shipped):  # noqa: F811
    stream = _stream()
    off = _run_stream(shipped, 0, stream)
    on = _run_stream(shipped, 50, stream)
    tiny = _run_stream(shipped, 1, stream)                                   # even an overflowing recorder changes nothing
    assert off[0] and off == on == tiny
    assert off[2]["merges_overflowed"] >= 1                                  # the stream really contains a rollover


def test_the_recorder_counters_are_part_of_builder_stats():
    assert RECORDER_COUNTERS <= {f.name for f in dataclasses.fields(BuilderStats)}
