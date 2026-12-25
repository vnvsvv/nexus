"""Rule engine (task A3a, and A3b: sequence and threshold rules).

Implemented: construction, startup policy, deterministic indexes, validated limits, the safeguards every event passes
through, evaluation of ``kind: single``, ``kind: sequence`` and ``kind: threshold`` rules (``scope: process`` only),
root selection and bounded suppression.

Calling contract (one engine per endpoint, single-threaded)
    for event in adapter:
        graph.apply(event)                  # A1: may raise ValueError on a malformed timestamp; then skip evaluate
        result = engine.evaluate(graph, event)

    * ``evaluate`` is called exactly once per event, IMMEDIATELY AFTER ``graph.apply(event)``, in the same order.
      Arrival order is the order of accepted ``evaluate`` calls, so equal timestamps are ordered by arrival, never by
      event id. The engine looks the event's process up in the graph (not the graph's event cache, whose eviction
      cannot affect it), so a call made after a later ``apply`` or ``gc`` may find the process gone: ``not_in_graph``.
    * Enrichment such as ``attributes.ti_hash_hit`` must be set on the event BEFORE ``graph.apply`` (A8).
    * The engine only reads the graph and the event; it mutates neither.

Startup policy (``strict``)
    A rule is *disabled* when it cannot be evaluated safely: it contains a ``regex`` predicate and no
    approved ``RegexBackend`` was given (Python's ``re`` has no timeout and is never run on event data), or its
    ``min_distinct`` exceeds ``limits.max_values_per_key``. No production backend exists yet, and an arbitrary
    callback is not one: ``regex_backend=`` is refused unless the object declares ``enforces_time_limit = True``
    (a declaration, not proof; the backend's own review is the safeguard). Non-strict (tests, tooling): disabled rules are listed in
    ``engine.disabled_rules``, logged at ERROR and counted. Strict (the live agent, A8): any disabled rule, any rule
    the loader rejected (``RuleSet.errors``) or an empty rule set raises ``RuleEngineError``. Coverage is never
    reduced silently. A rule set whose sequence steps need more candidate slots than
    ``limits.max_total_candidate_events`` is a configuration error and raises in both modes. A threshold rule is also
    disabled when its ``scope`` is ``lineage(N)`` (no agreed meaning yet), when ``group_by`` equals ``distinct_field``
    with ``min_distinct > 1`` (it could never fire), when ``min_distinct + 1`` exceeds ``max_threshold_bindings`` (a
    match could not prove itself), or when ``max_witnesses_per_value`` is below what its window and
    ``threshold_lateness_seconds`` need (see "Threshold rules").

Endpoint isolation
    An engine serves one endpoint and one OS. A8 MUST pass ``endpoint_id=`` in a live deployment; only tests and
    replay tools may let the first accepted event fix it. An event of another endpoint or OS, or whose
    ``process_instance_id`` does not start with ``<endpoint_id>:``, is rejected before it can touch any state, so ids
    of different endpoints never share a key.

Deduplication is best effort, within a horizon
    The engine remembers the ids of the last ``max_seen_events`` successfully evaluated events: those that passed every
    safeguard (disposition ``evaluated``, called "accepted" elsewhere in this module) and whose evaluation got as far
    as recording the id, whether or not they matched, including events that only sequence or threshold steps listen to.
    Events rejected or ignored before evaluation (every other disposition) are not recorded, and neither is an event
    whose call fails before that point. Only the id is compared, so the first successfully evaluated arrival wins: while
    its id is remembered, a later delivery never reaches the rules, even with different content, and does not renew the
    id's place in the first-in, first-out order. The other safeguards, the graph lookup among them, run before the
    duplicate check, so a redelivery is not always reported as ``duplicate`` (it is ``not_in_graph`` if its process has
    left the graph).

    This is not durable exactly-once processing. The memory lasts only as long as the engine, and an id that left the
    horizon (counted in ``seen_evicted``) is processed again if redelivered. For an unchanged event that a single rule
    had detected, the result is a ``SuppressedMatch`` if it selects the same root and the cap has not removed that
    ``(rule, root)`` entry, even when later events have outlived the entry. After a removal, or under another root (the
    graph may have changed), it is judged like any other detection and may be a new ``EngineMatch``. Merging such a
    repeat by root is planned for the incident builder (A4), and lifetime idempotency for the store (A5); neither is
    implemented yet, and this engine provides neither.

Single rules
    A rule with ``kind: single`` is evaluated for events of its OS and event type with ``predicates.evaluate_where``;
    no regex runs unless an approved backend is installed. A ``process_start`` that is a seeded placeholder
    (``attributes.placeholder`` is True or ``identity_resolution == "placeholder"``) was not observed and never matches.
    ``placeholder_starts_skipped`` counts the refused (rule, event) pairs, one for each rule whose predicates the event
    satisfied; it does not count distinct process starts. Another event for the same placeholder process counts again.
    A redelivery inside the dedup horizon does not, but one processed again after it does. A detection carries the
    event as evidence, the root process, the placeholder and inferred-identity facts for A4, and the response target,
    and converts to the contract ``RuleMatch`` with ``to_contract()``.

Sequence rules (bounded candidates, bounded search)
    Candidates. For every enabled sequence rule and step, an accepted event that satisfies the step's ``where`` (and
    is not a seeded placeholder start) is kept as a candidate, with its timestamp in milliseconds and its arrival rank.
    The store deduplicates event ids itself (first arrival wins), so a redelivery after the ``_seen`` horizon adds
    nothing. Nothing is removed by time, so a late, out-of-order event can still pair with older ones. Above
    ``max_candidates_per_step`` the OLDEST candidate by (timestamp, arrival) is removed, possibly the new one itself:
    ``sequence_candidates_expired`` if it was already outside the rule window at the new event's time, else
    ``sequence_candidates_evicted`` (rate-limited warning: a detection that needed it may be missed). Both labels are
    relative to that one event's time, like the suppression counters. "Expired" does not mean the candidate could never
    have mattered: under out-of-order delivery a later event stamped near it could still have needed it, so both
    counters are coverage-loss signals, the second one the stronger. The startup capacity check guarantees that the
    per-step limits never add up to more than ``max_total_candidate_events``.

    Search. Every event that satisfies at least one step is also an ANCHOR at that step (any step, not only the last,
    so a sequence completed by a late event is still found). The other steps are bound from their candidate stores by a
    depth-first search in rule-step order, over every anchor position of the event (in step order), and the search
    ENUMERATES distinct roots: each complete binding's root is selected as below, the first binding found for a root is
    that root's preferred binding, and later bindings of the same root are dropped. One detection is reported per
    distinct ``(rule, root)``, in discovery order, each with its own binding, evidence and facts; evidence of different
    roots is never combined. In an ordered rule the earliest bound event is step 0's, so the step-0 candidate fixes the
    root: a candidate whose root is already found is skipped and, once a binding completes, the search moves on to the
    next step-0 candidate. An unordered rule has no such shortcut and spends budget on equivalent bindings. A binding
    must satisfy:
    * one event per step: a single event never fills two steps;
    * the window: the span between the earliest and latest bound timestamps is at most ``window_seconds`` (inclusive);
    * order (``ordered: true``): steps follow the listed order by (timestamp, arrival rank), so equal timestamps are
      ordered by acceptance and never by event id; ``ordered: false`` has no order constraint;
    * lineage, on the graph at the time of the anchor: ``same`` is the same ``process_instance_id``; ``child_of`` is one
      observed parent link; ``descendant_of`` follows up to ``max_depth`` observed parent links (``include_self`` also
      accepts the same process). Links are followed through placeholders, never across a missing node, and nothing is
      inferred from PIDs;
    * every bound process is still in the graph. A candidate whose process left it is skipped and
      ``sequence_candidates_unavailable`` counts the (rule, event).
    Per step, candidates are tried nearest to the anchor's time first, then latest arrival; at most
    ``max_search_candidates`` are tried (``sequence_searches_truncated``). ONE budget of ``max_search_nodes`` examined
    candidates covers every anchor position of a (rule, event); when it runs out the search stops, the roots already
    found are reported, and ``sequence_searches_exhausted`` counts it (rate-limited warning). A search that ends exactly
    at the budget is complete and is not counted. These three counters are counted once per (rule, event), also when
    roots were found, because another root may have been missed: they mark incomplete coverage, not only a missed
    detection. A position where some step has no candidate at all cannot bind, so limits on its other steps are not a
    loss; neither is a plain miss.

    Result. ``matched_at`` is the latest bound event's time (the trigger's when events arrive in order); suppression
    is keyed and timed by it. The root is selected from the process of the EARLIEST bound event (docs/02 section 4:
    ``max_ancestors`` counts from the earliest bound process). ``placeholder_process_ids`` lists placeholder bound
    processes, then placeholders on the lineage paths between bound processes. ``identity_inferred_event_ids`` lists
    bound events whose ``identity_resolution`` is not "native". ``response_target_process_id`` is the process of
    ``response.target_step``. Candidates are not consumed by a match: a later completion for the same root is a
    ``SuppressedMatch`` carrying its full binding as evidence. Suppression is per ``(rule, root)``: each root found by
    one evaluation is registered once, independently, so one event may yield a new match for one root and a repeat for
    another, and a repeat of root A never suppresses root B.

Threshold rules (bounded, thinned witness sets)
    Counting. An accepted event of the rule's OS and event type that satisfies ``threshold.where`` (and is not a seeded
    placeholder start) is counted under the key ``(rule, process_instance_id, group)``: ``scope: process`` counts per
    process INSTANCE, so two processes that reuse a PID are never mixed. ``distinct_field`` and ``group_by`` values are
    compared like ``equals``: IP fields as addresses, Windows strings case-folded with ``\\`` as ``/``, Linux strings
    exactly, numbers by value (1 and 1.0 are one value), booleans apart from numbers. A missing value is not counted
    (not a loss); a present value that cannot be compared (a container, a non-finite number, an unparsable address) is
    not counted and ``threshold_values_unusable`` counts it. Values are kept exactly, never hashed into buckets.
    Witnesses. Each value keeps a short time-sorted list of real events (``(timestamp, arrival)`` order). After an
    insert, a MIDDLE witness whose two neighbours are at most ``window_seconds`` apart is removed ("thinning"). That is
    exact for window membership in any arrival order: an inclusive window that holds the removed witness holds one of its
    neighbours. The first and the latest witness of a value always survive thinning. A redelivered event id that is
    still a witness adds nothing.
    Detection. After the insert, the engine takes every inclusive window ``[x - W, x]`` that contains the event
    (``t <= x <= t + W``), finds the largest number of values with a witness inside, and reports a detection when it
    reaches ``min_distinct``. So a late event that completes a past window is found, and so is a new event whose window
    runs ahead of it. Among windows with the same count the LATEST is used. Evidence: for every value present in that
    window its latest retained witness inside it, plus the triggering event (always bound, even when it is an older repeat
    of a value), in ``(timestamp, arrival)`` order and named ``hit_001``, ``hit_002``, ... Every bound event is real, of
    one counting key, within one window. ``distinct_count`` is the window's count, ``counted_process_id`` the
    counting process, and the root is selected from it as below (reported, never used as the counting key).
    ``matched_at`` is the latest bound event's time. Above ``max_threshold_bindings`` the trigger and the most recent
    witnesses are kept (``threshold_bindings_truncated``); startup guarantees ``min_distinct + 1 <= max_threshold_bindings``
    so the kept events still prove the threshold. Threshold suppression is per ``(rule, counting process)`` (RULE-FORMAT:
    one detection per process; another destination group of the same process is a repeat, a sibling process is not).
    Time and capacity. The watermark M is the newest accepted event time (live mode: the earlier of that and the clock,
    so a future-dated event cannot move it). Completeness is guaranteed for events within ``threshold_lateness_seconds``
    (L) of M; ``threshold_events_late`` (more than L before M) and ``threshold_events_ahead`` (more than L after it, live
    only) count the others, which are still evaluated on a best-effort basis. Every witness such an event can need lies
    in ``[M - L - W, M + L]``, a span of ``2L + W`` that a thinned list fills with at most ``2 * ceil((2L + W) / W)``
    witnesses, plus one for the insert; a rule needing more than ``max_witnesses_per_value`` is disabled at startup
    (``threshold_witness_capacity``; 5 for the shipped 10 s windows and L = 2 s). Above ``max_witnesses_per_value`` the
    oldest witness of the value goes; a new value above ``max_values_per_key`` removes the value whose latest witness is
    oldest; a new key above ``max_threshold_keys`` removes the least recently updated key that is dead, else the least
    recently updated key. Each removal is ``*_expired`` when what goes is older than ``M - L - W`` (no supported event
    can need it) and ``*_evicted`` otherwise (a possible loss, with a rate-limited warning). Within the assumption (every
    event within L of M) and with no ``*_evicted`` count, no detection is lost.
    Value evictions, exactly. Let k = ceil((W + 2L) / W) (2 for the shipped rules). Assume (1) every event so far was
    within L of the watermark at its arrival (``threshold_events_late`` and ``_ahead`` are 0), (2) the live clock never
    goes back, and (3) ``max_values_per_key >= k * (min_distinct - 1) + 1`` (29 for min_distinct 15; the default is 32).
    Then a ``threshold_values_evicted`` removal happens only while the key already has a window at the threshold whose
    detection was reported (as a match or a repeat), and any detection it costs ends within 2 * (W + L) of that report.
    Proof: the victim has the oldest latest witness and is not dead, so every value's latest witness lies in
    [M - L - W, M + L], a span covered by k windows; one of them holds at least min_distinct values. The last of those
    witnesses to arrive was evaluated with all of them present (an event retained now was retained since its arrival),
    so that window was detected then, no earlier than M - L - W. A detection that needs the victim ends by M + L + W.
    So (4) when also ``incident_window_seconds >= 2 * (W + L)`` (24 s; the shipped rules use 120 s) and the
    ``(rule, process)`` suppression entry is retained (no ``suppression_evicted``), the cost is repeat evidence only,
    never a first detection. Without these conditions it is a possible loss of detection coverage: counted and logged,
    not recovered. ``test_engine_threshold.py`` checks the claim against an all-events oracle and shows a loss below
    the value bound.
    ``distinct_count`` is the count of the reported window. It can differ from the number of bindings even in a new
    match: the trigger is bound in addition when thinning represents its value by another witness, and truncation
    keeps fewer bindings than values.

Root selection (never decides whether a rule matches)
    From the process of the matching event (for a sequence, of its earliest bound event), follow the OBSERVED
    parent links up to ``context.max_ancestors`` generations, by ``process_instance_id`` only. The climb stops before
    a parent that is missing from the graph (never observed, or evicted), a placeholder, or a process on the system
    stop list (``root_stop_binaries``, compared by case-folded file name). Nothing is invented: ``root_parent_missing`` and ``root_parent_is_placeholder`` report a
    gap for A4 instead of filling it, and a stop-list boundary or the generation cap is not a gap.

Suppression (sliding window, bounded)
    State is keyed by ``(rule_id, root_process_instance_id)`` and judged by event timestamps, in whole milliseconds. A
    detection with no entry for its key returns an ``EngineMatch`` and creates one that expires
    ``incident_window_seconds`` later. While the entry is retained, a detection with ``event_time < expires_at`` returns
    a ``SuppressedMatch`` carrying the new evidence; at ``expires_at`` or later it is a new match with a new window. A
    repeat moves the expiry to the latest hit plus the window, never backwards: an event older than the latest hit is
    still suppressed, however old, and leaves the window as it was. Another rule on the same root, or the same rule on
    another root, is independent.

    Expiry is lazy. Nothing sweeps by time, because an entry that has expired for one event may still be needed by a
    late one. An entry stays until a detection for its own key finds it expired and replaces it, or the cap
    (``max_suppression_entries``) removes it, so ``state_sizes()`` counts retained entries, expired ones included. If
    adding a new key exceeds the cap, one other entry is removed. The first one, in least-recently-updated order (that of
    processing, not of timestamps), that has expired AT THE NEW EVENT'S TIME is chosen (``suppression_expired``, which
    also counts a same-key replacement). If none has, the least recently updated one goes (``suppression_evicted``, with
    a rate-limited warning: its detection may fire again). Both labels are relative to that one event's time, not to
    the whole stream: a future-dated event can remove as "expired" an entry that events arriving afterwards still
    needed, and a late event can count as evicted an entry that newer events have already outlived. Suppression is
    therefore guaranteed only while its entry is retained, never for a lifetime.

Memory (counts, not bytes)
    Every runtime structure is bounded by an ``EngineLimits`` field, per key and globally, and starts empty:
    nothing is preallocated. ``EngineLimits`` and ``RuleEngine.state_bounds()`` state *item counts* that the
    implementation must enforce. They are not byte guarantees. Every threshold witness and sequence candidate holds a
    whole ``HostEvent``; a synthetic measurement put a threshold witness at about 2.6 KiB, so the default threshold bound
    (256 x 32 x 5 = 40,960 witnesses) is about 100 MiB (README, "Threshold rules"). That is threshold state alone: the
    graph, sequence and other agent memory must be measured together during A8 integration.

Time
    No wall clock is read unless a ``clock`` is supplied (live mode), so replay is deterministic. With a clock, an
    event more than ``max_future_skew_seconds`` ahead of it is ignored and counted.

Rules the later steps must keep (approved A3 decisions)
    * Threshold evidence is always a valid witness inside the reported window: each counted value is represented by its
      latest RETAINED event inside that window, never by an occurrence outside it, and the triggering event is always
      bound. (With in-order delivery that is the value's latest event; thinning only removes events between two kept
      ones that cover the same windows.)
    * A new detection (``EngineMatch``), a repeat of an active ``(rule, root)`` (``SuppressedMatch``) and any other
      event of an open incident are three different things: A4 extends incident evidence from the second without
      creating a second rule match.
    * Every loss of detection coverage (search limits, evicted state, unsupported regex) must be countable in
      ``EngineStats`` or listed in ``disabled_rules``; counters are added together with the code that can lose.
    * State is never shared across endpoints, and no ancestry or relationship is invented for a missing or
      disconnected root: a gap is reported, not filled.
"""
from __future__ import annotations

import bisect
import json
import logging
import math
from collections import OrderedDict
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta, timezone
from types import MappingProxyType
from typing import Any, Final, Literal

from nexus_contracts import HostEvent
from nexus_contracts import RuleMatch as ContractRuleMatch

from .graph import ProcessGraph, format_utc, parse_utc
from .predicates import _IP_FIELDS, RegexBackend, _fold, _ip, evaluate_where, get_field, has_regex
from .rules import Lineage, Rule, RuleError, RuleSet, Step

log = logging.getLogger(__name__)

__all__ = ["DEFAULT_ROOT_STOP_BINARIES", "DisabledRule", "Disposition", "EngineLimits", "EngineMatch", "EngineResult",
           "EngineStats", "IndexEntry", "RuleEngine", "RuleEngineError", "SuppressedMatch", "check_match_consistency",
           "check_suppressed_consistency", "events_agree", "root_consistency", "suppression_key"]

Disposition = Literal["evaluated", "duplicate", "future", "foreign", "bad_identity", "not_in_graph", "no_rules"]

DEFAULT_ROOT_STOP_BINARIES: Final = frozenset({
    "systemd", "init", "sshd", "login",
    "explorer.exe", "services.exe", "svchost.exe", "winlogon.exe", "wininit.exe", "userinit.exe",
})

_EPOCH: Final = datetime(1970, 1, 1, tzinfo=timezone.utc)
_MS: Final = timedelta(milliseconds=1)
_ENDPOINT_CHARS: Final = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")     # the contract's endpoint_id alphabet
_WARN_EVERY: Final = 1000


def _log_safely(level: int, message: str, *args: object) -> None:
    """Log a diagnostic without letting a broken log sink break detection.

    A handler or filter that raises ``Exception`` (full disk, bad formatter, ...) would otherwise propagate out of
    ``evaluate``. The error is dropped on purpose: reporting it through another logger call could fail the same way, and
    the diagnostic is only advisory (the counters in ``EngineStats`` stay the source of truth). Ordinary exceptions are
    dropped. ``MemoryError`` is a subclass of ``Exception``, so it is re-raised explicitly; ``KeyboardInterrupt`` and
    ``SystemExit`` derive from ``BaseException`` and are never caught. None of these is suppressed, and no atomicity is
    claimed when one of them interrupts evaluation.
    """
    try:
        log.log(level, message, *args)
    except MemoryError:
        raise
    except Exception:  # noqa: BLE001
        pass


def _to_ms(moment: datetime) -> int:
    """Exact integer milliseconds since the epoch (no float rounding)."""
    return (moment - _EPOCH) // _MS


# ---------------------------------------------------------------------------------------------- limits
# name: (default, minimum, ceiling). Ceilings only guard against absurd configurations.
_LIMITS: Final = {
    "max_candidates_per_step": (128, 1, 10_000),          # sequence state: events kept per rule step
    "max_search_candidates": (64, 1, 10_000),             # sequence search: candidates tried per step and anchor
    "max_search_nodes": (2_000, 1, 1_000_000),            # sequence search: nodes explored per anchor
    "max_total_candidate_events": (50_000, 1, 5_000_000),  # sequence state: all steps of all rules together
    "max_threshold_keys": (256, 1, 1_000_000),            # threshold state: (rule, counting process, group) keys
    "max_values_per_key": (32, 1, 100_000),               # threshold state: distinct values kept per key
    "max_threshold_bindings": (200, 1, 200),              # evidence references per match (Incident.evidence is capped at 200)
    "max_suppression_entries": (4_096, 1, 1_000_000),     # suppression state: (rule, root) entries
    "max_seen_events": (50_000, 1, 10_000_000),           # duplicate tracking horizon (best effort, not lifetime)
    "max_future_skew_seconds": (300, 0, 86_400),          # live mode: how far ahead of the clock an event may be
    "threshold_lateness_seconds": (2, 0, 60),             # threshold completeness: how far from the watermark an event may be
    "max_witnesses_per_value": (5, 1, 1_000),             # threshold state: witness events kept per distinct value
}
_MAX_THRESHOLD_RECORDS: Final = 5_000_000                 # max_threshold_keys * max_values_per_key
_MAX_THRESHOLD_WITNESSES: Final = 25_000_000              # max_threshold_keys * max_values_per_key * max_witnesses_per_value


@dataclass(frozen=True)
class EngineLimits:
    """Validated, immutable bounds for the engine's runtime state. Invalid values raise ``ValueError``."""

    max_candidates_per_step: int = 128
    max_search_candidates: int = 64
    max_search_nodes: int = 2_000
    max_total_candidate_events: int = 50_000
    # 256 x 32 x 5 = 40,960 threshold witnesses at most, about 100 MiB of retained events (README, "Threshold rules").
    max_threshold_keys: int = 256
    max_values_per_key: int = 32
    max_threshold_bindings: int = 200
    max_suppression_entries: int = 4_096
    max_seen_events: int = 50_000
    max_future_skew_seconds: int = 300
    # Provisional engineering defaults, not values validated in production (module docstring, "Threshold rules"):
    threshold_lateness_seconds: int = 2
    max_witnesses_per_value: int = 5

    def __post_init__(self) -> None:
        problems: list[str] = []
        for name, (_, low, high) in _LIMITS.items():
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int):
                problems.append(f"{name}: must be an integer, got {value!r}")
            elif not low <= value <= high:
                problems.append(f"{name}: must be between {low} and {high}, got {value}")
        if not problems:
            if self.max_search_candidates > self.max_candidates_per_step:
                problems.append("max_search_candidates: cannot exceed max_candidates_per_step")
            if self.max_candidates_per_step > self.max_total_candidate_events:
                problems.append("max_candidates_per_step: cannot exceed max_total_candidate_events")
            if self.max_threshold_keys * self.max_values_per_key > _MAX_THRESHOLD_RECORDS:
                problems.append(f"max_threshold_keys * max_values_per_key: cannot exceed {_MAX_THRESHOLD_RECORDS}")
            elif self.max_threshold_keys * self.max_values_per_key * self.max_witnesses_per_value > _MAX_THRESHOLD_WITNESSES:
                problems.append("max_threshold_keys * max_values_per_key * max_witnesses_per_value: cannot exceed "
                                f"{_MAX_THRESHOLD_WITNESSES}")
        if problems:
            raise ValueError("invalid EngineLimits: " + "; ".join(problems))


# ---------------------------------------------------------------------------------------------- errors, reports
@dataclass(frozen=True)
class DisabledRule:
    """A rule the engine refused to enable. ``code`` is the first reason, ``reason`` lists all of them."""

    rule_id: str
    code: Literal["regex_backend_unavailable", "min_distinct_exceeds_limit", "threshold_scope_unsupported",
                  "threshold_never_fires", "threshold_bindings_too_small", "threshold_witness_capacity"]
    reason: str


class RuleEngineError(ValueError):
    """Strict startup found rules that cannot be enabled safely, or the configuration cannot be honoured."""

    def __init__(self, message: str, disabled: Iterable[DisabledRule] = (), load_errors: Iterable[RuleError] = ()) -> None:
        self.disabled = tuple(disabled)
        self.load_errors = tuple(load_errors)
        super().__init__(message)

    def __reduce__(self):
        return (self.__class__, (self.args[0], self.disabled, self.load_errors))


@dataclass(frozen=True)
class IndexEntry:
    """One place a rule listens: a sequence/single step, or the event type of a threshold rule."""

    rule_id: str
    kind: Literal["single", "sequence", "threshold"]
    step_index: int | None            # None for a threshold rule
    step_name: str | None


@dataclass(frozen=True)
class EngineStats:
    """A point-in-time copy of the engine's counters. Skips are categorized; none is silent."""

    events_received: int = 0
    events_evaluated: int = 0                 # accepted: passed every safeguard (the arrival count)
    events_ignored_duplicate: int = 0
    events_ignored_future: int = 0
    events_ignored_not_in_graph: int = 0
    events_ignored_no_rules: int = 0          # no enabled rule listens to this (os, event type): normal, not a loss
    events_rejected_foreign: int = 0          # another endpoint or OS than the one this engine serves
    events_rejected_bad_identity: int = 0     # process_instance_id not prefixed with the event's endpoint_id
    seen_evicted: int = 0                     # tracked event ids dropped to honour max_seen_events (the horizon moved)
    matches_emitted: int = 0                  # new EngineMatch results
    matches_suppressed: int = 0               # SuppressedMatch results (a repeat before expiry, late ones included)
    placeholder_starts_skipped: int = 0       # (rule, event) pairs refused: a seeded placeholder start satisfied the rule
    # The next two are judged at the triggering event's time only (module docstring, "Suppression"):
    suppression_expired: int = 0              # entries expired then: replaced by their key, or removed at the cap
    suppression_evicted: int = 0              # entries live then but removed at the cap: a possible duplicate match
    # Sequence coverage (module docstring, "Sequence rules"). The first two are judged at the triggering event's time.
    sequence_candidates_expired: int = 0      # dropped at max_candidates_per_step, outside the window of the event that
    #                                           caused the drop (a later, out-of-order event might still have needed it)
    sequence_candidates_evicted: int = 0      # dropped at max_candidates_per_step while inside that window: likely loss
    # The next three count (rule, event) evaluations whose search may be INCOMPLETE, once each whatever the number of
    # anchor positions, and also when some roots were found: another root may have been missed.
    sequence_searches_truncated: int = 0      # candidates past max_search_candidates were not tried
    sequence_searches_exhausted: int = 0      # the shared max_search_nodes budget ran out before the search ended
    sequence_candidates_unavailable: int = 0  # in-window candidates were skipped because their process left the graph
    # Threshold coverage (module docstring, "Threshold rules"); counted once per (rule, event) or per removal.
    threshold_events_late: int = 0            # stamped more than threshold_lateness_seconds before the watermark
    threshold_events_ahead: int = 0           # live mode: stamped more than threshold_lateness_seconds after it
    # Removed at a cap. "expired": outside every window a supported event can share, so harmless ONLY while
    # threshold_events_late and threshold_events_ahead stay at 0. "evicted": still needed: a possible loss.
    threshold_witnesses_expired: int = 0
    threshold_witnesses_evicted: int = 0
    threshold_values_expired: int = 0
    threshold_values_evicted: int = 0
    threshold_keys_expired: int = 0
    threshold_keys_evicted: int = 0
    threshold_values_unusable: int = 0        # the distinct or group value is present but cannot be counted
    threshold_bindings_truncated: int = 0     # evidence cut at max_threshold_bindings (still proves the threshold)
    rules_enabled: int = 0
    rules_disabled: int = 0
    rules_rejected_at_load: int = 0


_COUNTERS: Final = tuple(f.name for f in fields(EngineStats) if not f.name.startswith("rules_"))


# ---------------------------------------------------------------------------------------------- matches
def _freeze(mapping: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(dict(mapping))


@dataclass(frozen=True, eq=False)
class EngineMatch:
    """A new rule detection: the ``RuleMatch{rule, bindings, root}`` of docs/02 section 4, plus the facts A4 needs.

    ``to_contract()`` produces the contract ``nexus_contracts.RuleMatch`` (rule_id, rule_version, matched_at_utc,
    bindings) and nothing else; ``root`` and the rest stay internal.
    """

    rule: Rule
    bindings: Mapping[str, str]                    # step -> event_id (a threshold uses hit_001, hit_002, ...)
    events: Mapping[str, HostEvent]                # step -> the bound event (same keys as bindings, or a subset)
    root_process_instance_id: str
    matched_at: datetime                           # time of the latest bound event (a single rule: the triggering one)
    trigger_event_id: str
    process_by_step: Mapping[str, str] = field(default_factory=dict)
    placeholder_process_ids: tuple[str, ...] = ()       # placeholder bound processes, then placeholders on lineage paths
    identity_inferred_event_ids: tuple[str, ...] = ()   # bound events whose identity_resolution is not "native"
    root_parent_is_placeholder: bool = False
    root_parent_missing: bool = False
    response_target_process_id: str | None = None
    counted_process_id: str | None = None          # threshold only
    distinct_count: int | None = None              # threshold only

    def __post_init__(self) -> None:
        _check_detection(self.bindings, self.events, self.trigger_event_id, self.matched_at, self.root_process_instance_id)
        object.__setattr__(self, "bindings", _freeze(self.bindings))
        object.__setattr__(self, "events", _freeze(self.events))
        object.__setattr__(self, "process_by_step", _freeze(self.process_by_step))
        object.__setattr__(self, "placeholder_process_ids", tuple(self.placeholder_process_ids))
        object.__setattr__(self, "identity_inferred_event_ids", tuple(self.identity_inferred_event_ids))
        if not set(self.identity_inferred_event_ids) <= set(self.bindings.values()):
            raise ValueError("identity_inferred_event_ids must be bound events")

    def to_contract(self) -> ContractRuleMatch:
        return ContractRuleMatch(rule_id=self.rule.id, rule_version=self.rule.version,
                                 matched_at_utc=format_utc(self.matched_at), bindings=dict(self.bindings))


# TODO(A4): when building incidents, handle a repeat that is older than its incident or arrives after it closed, and
# deduplicate evidence by event id (past the dedup horizon the same event can be reported again).
@dataclass(frozen=True, eq=False)
class SuppressedMatch:
    """The same rule detected again for a ``(rule, root)`` whose suppression entry has not expired at this event's
    time. It is not a new rule match; the planned incident builder (A4) is to add its evidence to that detection's
    incident.

    ``match`` is the ``EngineMatch`` the engine would have emitted for this detection had it been new: the complete
    facts (``counted_process_id``, ``distinct_count``, ``process_by_step``, placeholders, identity doubts, response
    target). The engine always sets it; it is optional only so that a ``SuppressedMatch`` can still be built without
    it. When present it must describe the same detection as the outer fields (same rule, root, ``matched_at``,
    trigger, bindings and bound events), otherwise construction raises ``ValueError``. It is a reference to an
    object the engine builds for every candidate anyway, so a repeat adds no event copies. The suppression key is
    unchanged: ``(rule, root)``, or ``(rule, counted_process_id)`` for a threshold rule."""

    rule: Rule
    root_process_instance_id: str
    matched_at: datetime
    trigger_event_id: str
    bindings: Mapping[str, str]
    events: Mapping[str, HostEvent]
    match: EngineMatch | None = None

    def __post_init__(self) -> None:
        _check_detection(self.bindings, self.events, self.trigger_event_id, self.matched_at, self.root_process_instance_id)
        object.__setattr__(self, "bindings", _freeze(self.bindings))
        object.__setattr__(self, "events", _freeze(self.events))
        if self.match is not None:
            _check_same_detection(self, self.match)
            check_match_consistency(self.match)


# The class itself, captured at import: tests replace the module attribute ``EngineMatch`` with a wrapper function to
# inject failures, and ``isinstance`` needs a type.
_ENGINE_MATCH_TYPE = EngineMatch


def _engine_repeat(**fields: Any) -> SuppressedMatch:
    """The engine's own repeat: built from the very variables of the ``fresh`` match it carries, so it agrees with it by
    construction. The cheap same-detection check still runs; the O(bindings) ``check_match_consistency`` does not (a
    threshold storm builds one per event). Consumers run it when they rely on the metadata (the incident builder does)."""
    match = fields.pop("match")
    repeat = SuppressedMatch(**fields)
    _check_same_detection(repeat, match)
    object.__setattr__(repeat, "match", match)
    return repeat


def _check_same_detection(repeat: SuppressedMatch, match: Any) -> None:
    """``match`` must be the ``EngineMatch`` of the very detection ``repeat`` describes."""
    if not isinstance(match, _ENGINE_MATCH_TYPE):
        raise ValueError("SuppressedMatch.match must be an EngineMatch or None")
    same = (
        (repeat.rule is match.rule or repeat.rule == match.rule)
        and repeat.root_process_instance_id == match.root_process_instance_id
        and repeat.matched_at == match.matched_at
        and repeat.trigger_event_id == match.trigger_event_id
        and dict(repeat.bindings) == dict(match.bindings)
        and set(repeat.events) == set(match.events)
        and all(events_agree(repeat.events[step], match.events[step]) for step in repeat.events)
    )
    if not same:
        raise ValueError("SuppressedMatch.match does not describe the same detection (rule, root, matched_at, trigger, "
                         "bindings and bound events must be equal)")


def suppression_key(match: EngineMatch) -> tuple[str, str]:
    """The key the engine's suppression entry for ``match`` is stored under: ``(rule, counting process)`` for a threshold
    rule, ``(rule, root)`` for a single or sequence rule. Grouping (the root), detection identity (rule, trigger,
    bindings) and incident generation are different things; this is only the key a repeat is suppressed under."""
    if match.rule.kind == "threshold":
        if match.counted_process_id is None:
            raise ValueError("a threshold match has no counted process: its suppression key is unknown")
        return (match.rule.id, match.counted_process_id)
    return (match.rule.id, match.root_process_instance_id)


def check_suppressed_consistency(repeat: SuppressedMatch, limits: EngineLimits | None = None) -> EngineMatch:
    """Revalidate ``repeat`` at the point a consumer relies on it and return its complete ``EngineMatch``.

    The engine builds its own repeats through an internal path that skips the O(bindings) structural check (a threshold
    storm builds one per event), and the objects they hold are mutable, so a consumer must run this itself: the outer
    fields must still describe the same detection as ``match`` (same rule, root, time, trigger, bindings and the same
    bound events), and ``match`` must be structurally consistent (``check_match_consistency``, with ``limits`` when given).
    Raises ``ValueError``.
    It does not prove the detection was correct; it proves the facts a consumer reads agree with each other."""
    if repeat.match is None:
        raise ValueError("the suppressed match carries no EngineMatch: its facts cannot be checked")
    _check_same_detection(repeat, repeat.match)
    check_match_consistency(repeat.match, limits)
    return repeat.match


def _check_detection(bindings: Mapping[str, str], events: Mapping[str, HostEvent], trigger: str, matched_at: datetime,
                     root: str) -> None:
    if not bindings:
        raise ValueError("a detection needs at least one binding")
    for step, event_id in bindings.items():
        if not isinstance(step, str) or not isinstance(event_id, str):
            raise ValueError("bindings map step names to event ids (both strings)")
    if trigger not in bindings.values():
        raise ValueError("trigger_event_id must be one of the bound events")
    first: dict[str, HostEvent] = {}
    for step, bound in events.items():
        if step not in bindings or bound.event_id != bindings[step]:
            raise ValueError(f"events[{step!r}] does not match bindings[{step!r}]")
        seen = first.setdefault(bound.event_id, bound)
        if seen is not bound and not events_agree(seen, bound):
            raise ValueError(f"event {bound.event_id!r} is bound twice with different content; one event id is one event")
    if matched_at.tzinfo is None:
        raise ValueError("matched_at must be timezone-aware")
    if not root:
        raise ValueError("a detection needs a root process")


def events_agree(a: HostEvent, b: HostEvent) -> bool:
    """True only when ``a`` and ``b`` are the same event: the same object, or equal with the same published JSON.

    Plain ``==`` treats ``1`` and ``1.0`` (and ``True`` and ``1``) as equal although they publish differently, so a
    non-identical pair must also have the same canonical JSON. Used wherever one event id could be given two contents
    (O-N2). Whether an event can be published at all is a separate question (the builder's preflight)."""
    if a is b:
        return True
    if a.event_id != b.event_id or a != b:
        return False
    try:
        return _canonical_event(a) == _canonical_event(b)
    except (TypeError, ValueError):
        return False


def _canonical_event(event: HostEvent) -> str:
    return json.dumps(event.model_dump(mode="json", exclude_none=True), sort_keys=True, ensure_ascii=True,
                      allow_nan=False, separators=(",", ":"))


def check_match_consistency(match: EngineMatch, limits: EngineLimits | None = None) -> None:
    """Raise ``ValueError`` when ``match``'s metadata contradicts its own bound events, its rule, or itself (O-N1).

    ``limits`` (the engine's configured ``EngineLimits``; a consumer that has the engine passes ``engine.limits``) adds the
    COUNTING CAPACITY of a threshold match: ``distinct_count`` cannot exceed ``max_values_per_key`` (the engine never holds
    more values of a key), the bindings cannot exceed ``max_threshold_bindings``, and a count that the bound hits do not
    show (fewer distinct values than ``distinct_count``) needs a legitimate cause: the bindings were cut at
    ``max_threshold_bindings`` (exactly that many are bound, of which all but the trigger are distinct values). Without
    ``limits`` only the engine-independent checks run. This is not a proof of the engine's historical counting state.

    STRUCTURAL ONLY. It proves that the facts a consumer will rely on agree with each other and with the rule's declared
    shape: every binding has its event; step names, event types and OS follow the rule; ``process_by_step`` is the bound
    events' processes; ``matched_at`` is the latest bound time; identity doubts are exactly the bound events that report
    one; the response target is the rule's target step's process (and absent when the rule has no response); a threshold
    match counts one process, one group, and between ``min_distinct`` and ``distinct_count`` distinct values; the
    ancestry flags do not contradict each other.

    It does NOT prove that the detection was correct. Whether the root is a real ancestor of the bound processes, whether a
    sequence's order, lineage and window held, whether a threshold's count was true, and whether the listed placeholders
    are placeholders in the graph all need the original graph or the engine's state; the incident builder cross-checks
    the graph facts it can read (see ``IncidentBuilder``), and the rest is the engine's responsibility."""
    problems = _match_problems(match, limits)
    if problems:
        raise ValueError("match is internally inconsistent: " + "; ".join(problems[:3]))


def _match_problems(m: EngineMatch, limits: EngineLimits | None = None) -> list[str]:
    rule = m.rule
    if rule.kind == "threshold" and len(m.bindings) < rule.threshold.min_distinct:
        return [f"a threshold match binds {len(m.bindings)} hits, fewer than min_distinct={rule.threshold.min_distinct}: "
                "it cannot prove its threshold"]
    if set(m.events) != set(m.bindings):
        return ["every binding needs its bound event (events and bindings name different steps)"]
    if set(m.process_by_step) != set(m.bindings):
        return ["process_by_step must give the process of every binding"]
    out: list[str] = []
    spec = rule.threshold if rule.kind == "threshold" else None
    if spec is None:
        expected_steps = {step.name: step for step in rule.steps}
        if set(m.bindings) != set(expected_steps):
            out.append(f"bindings {sorted(m.bindings)} are not the steps of {rule.id} {sorted(expected_steps)}")
    else:
        names = {f"hit_{n:03d}" for n in range(1, len(m.bindings) + 1)}
        if set(m.bindings) != names:
            out.append("a threshold match's bindings must be hit_001..hit_N")
    for step, event in m.events.items():
        if event.os not in rule.os:
            out.append(f"event {event.event_id} is {event.os}, rule {rule.id} is {'/'.join(rule.os)}")
        want = spec.event_type if spec is not None else (expected_steps[step].event_type if step in expected_steps else None)
        if want is not None and event.event_type != want:
            out.append(f"event {event.event_id} is a {event.event_type}, step {step!r} needs a {want}")
        if m.process_by_step[step] != event.process_instance_id:
            out.append(f"process_by_step[{step!r}] is not the process of event {event.event_id}")
    if m.matched_at != max(parse_utc(event.timestamp_utc) for event in m.events.values()):
        out.append("matched_at is not the time of the latest bound event")
    inferred = {event.event_id for event in m.events.values() if _is_inferred(event)}
    if set(m.identity_inferred_event_ids) != inferred:
        out.append("identity_inferred_event_ids must be exactly the bound events whose identity_resolution is not native")
    if m.root_parent_is_placeholder and m.root_parent_missing:
        out.append("the root's parent cannot be both a placeholder and missing")
    if len(set(m.placeholder_process_ids)) != len(m.placeholder_process_ids) or not all(
            isinstance(p, str) and p for p in m.placeholder_process_ids):
        out.append("placeholder_process_ids must be distinct non-empty ids")
    if rule.response is None:
        if m.response_target_process_id is not None:
            out.append(f"rule {rule.id} has no response but the match names a response target")
    elif m.response_target_process_id != m.process_by_step.get(rule.response.target_step):
        out.append("response_target_process_id is not the process of the rule's response target step")
    if spec is None:
        if m.counted_process_id is not None or m.distinct_count is not None:
            out.append("counted_process_id and distinct_count belong to threshold matches only")
        return out
    if m.counted_process_id is None or m.distinct_count is None:
        out.append("a threshold match needs counted_process_id and distinct_count")
        return out
    if any(p != m.counted_process_id for p in m.process_by_step.values()):
        out.append("every threshold hit must belong to the counted process")
    values = {_canonical_value(event, spec.distinct_field) for event in m.events.values()}
    groups = {_canonical_value(event, spec.group_by) if spec.group_by is not None else None for event in m.events.values()}
    if None in values or _UNUSABLE in values:
        out.append("a threshold hit has no countable value")
    elif not spec.min_distinct <= len(values) <= m.distinct_count:
        out.append(f"{len(values)} distinct counted values in the hits, distinct_count {m.distinct_count}, "
                   f"min_distinct {spec.min_distinct}: the count is not supported")
    if m.distinct_count < spec.min_distinct or len(m.bindings) > m.distinct_count + 1:
        out.append("distinct_count is below min_distinct or smaller than the bound hits allow")
    if limits is not None:
        cap = limits.max_threshold_bindings
        if m.distinct_count > limits.max_values_per_key:
            out.append(f"distinct_count {m.distinct_count} exceeds max_values_per_key {limits.max_values_per_key}: "
                       "the engine cannot count that many values of one key")
        if len(m.bindings) > cap:
            out.append(f"{len(m.bindings)} bindings exceed max_threshold_bindings {cap}")
        elif None not in values and _UNUSABLE not in values and m.distinct_count > len(values) and (
                len(m.bindings) != cap or len(values) < len(m.bindings) - 1):
            out.append(f"distinct_count {m.distinct_count} but the {len(m.bindings)} bound hits show {len(values)} "
                       f"distinct values, and max_threshold_bindings {cap} does not explain the missing witnesses")
    if len(groups) != 1 or _UNUSABLE in groups or (spec.group_by is not None and None in groups):
        out.append("threshold hits must share one group value")
    return out


@dataclass(frozen=True)
class EngineResult:
    """What one ``evaluate`` call produced. ``disposition`` says what happened to the event, so a skip is never silent."""

    matches: tuple[EngineMatch, ...] = ()
    suppressed: tuple[SuppressedMatch, ...] = ()
    disposition: Disposition = "evaluated"


# ---------------------------------------------------------------------------------------------- engine
def _normalize_stop_list(names: Collection[str]) -> frozenset[str]:
    out = set()
    for name in names:
        if not isinstance(name, str) or not name.strip() or "/" in name or "\\" in name:
            raise ValueError(f"root_stop_binaries entries must be bare, non-empty file names, got {name!r}")
        out.add(name.strip().casefold())
    return frozenset(out)


def _regex_locations(rule: Rule) -> list[str]:
    """Where a rule needs a regex backend (empty when it does not), using the predicate layer's own test."""
    where: list[str] = []
    for index, step in enumerate(rule.steps):
        where += [f"steps[{index}].where[{p.field!r}]" for p in step.where if has_regex((p,))]
    if rule.threshold is not None:
        where += [f"threshold.where[{p.field!r}]" for p in rule.threshold.where if has_regex((p,))]
    return where


def _is_seeded_placeholder_start(event: HostEvent) -> bool:
    """A ``process_start`` that stands in for a process whose start was never observed (for example the psutil seed)."""
    attributes = event.attributes
    return attributes.get("placeholder") is True or attributes.get("identity_resolution") == "placeholder"


def _is_inferred(event: HostEvent) -> bool:
    """The sensor reported a process identity other than its native id (``identity_resolution`` is not "native")."""
    resolution = event.attributes.get("identity_resolution")
    return isinstance(resolution, str) and resolution != "native"


def _file_name(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].casefold()


@dataclass(frozen=True)
class _Root:
    process_id: str
    parent_is_placeholder: bool      # the root's parent is a placeholder: its real parent was never observed
    parent_missing: bool             # the root's parent id is known but the node is gone (never seen, or evicted)


def _select_root(graph: ProcessGraph, node: Any, max_ancestors: int, stop_binaries: frozenset[str]) -> _Root:
    """Climb the OBSERVED parent links of ``node`` by ``process_instance_id``, at most ``max_ancestors`` generations.

    The climb stops before a parent that is missing, a placeholder, already visited, or a stop-list system process.
    Nothing is invented. Only the facts about the root's own parent are reported; a stop-list boundary or the
    generation cap is a deliberate limit, not a gap.
    """
    current, visited = node, {node.process_instance_id}
    for _ in range(max_ancestors):
        parent_id = current.parent_process_instance_id
        parent = graph.get(parent_id) if parent_id is not None else None
        if (parent is None or parent.placeholder or parent.process_instance_id in visited
                or _file_name(parent.binary) in stop_binaries):
            break
        visited.add(parent.process_instance_id)
        current = parent
    parent_id = current.parent_process_instance_id
    parent = graph.get(parent_id) if parent_id is not None else None
    return _Root(current.process_instance_id, parent is not None and parent.placeholder,
                 parent_id is not None and parent is None)


def root_consistency(graph: ProcessGraph, process_ids: Collection[str], root_id: str, max_ancestors: int,
                     stop_binaries: frozenset[str]) -> Literal["verified", "unavailable", "contradicted"]:
    """Is ``root_id`` a root that ``_select_root`` could have chosen from one of the bound ``process_ids``?

    It follows the same OBSERVED parent links, generation cap and boundaries (a missing parent, a placeholder, a visited
    process, a stop-list process). ``verified``: the root lies on the permitted climb of some bound process.
    ``contradicted``: every bound process is known, its permitted climb ended at a boundary or the cap, and the root is
    not on any of them. ``unavailable``: the graph cannot tell (a bound process or a parent is no longer observed), so
    nothing is proven either way. Necessary, not sufficient: it does not pick the anchor a rule used, so it never
    re-roots a detection."""
    unavailable = False
    for process_id in dict.fromkeys(process_ids):
        node = graph.get(process_id)
        if node is None:
            unavailable = True
            continue
        if node.process_instance_id == root_id:
            return "verified"
        current, visited = node, {process_id}
        for _ in range(max_ancestors):
            parent_id = current.parent_process_instance_id
            if parent_id is None:
                break
            parent = graph.get(parent_id)
            if parent is None:
                unavailable = True
                break
            if parent.placeholder or parent.process_instance_id in visited or _file_name(parent.binary) in stop_binaries:
                break
            if parent.process_instance_id == root_id:
                return "verified"
            visited.add(parent.process_instance_id)
            current = parent
    return "unavailable" if unavailable else "contradicted"


# ---------------------------------------------------------------------------------------------- sequence helpers
@dataclass(frozen=True, eq=False)
class _Candidate:
    """An accepted event that satisfied one sequence step's ``where``. ``rank`` is its arrival rank (``arrival_count``
    when it was accepted); ``(t_ms, rank)`` orders events: by timestamp, equal timestamps by arrival, never by id."""

    event: HostEvent
    t_ms: int
    rank: int

    @property
    def key(self) -> tuple[int, int]:
        return self.t_ms, self.rank


class _SearchExhausted(Exception):
    """Internal: the search reached ``max_search_nodes``."""


def _lineage_path(graph: ProcessGraph, child: str, of: str, lineage: Lineage) -> list[Any] | None:
    """The intermediate nodes between ``child`` and ``of`` if ``child`` satisfies ``lineage`` relative to ``of``,
    else None. Follows OBSERVED parent links by ``process_instance_id`` (through placeholders, as ``RULE-FORMAT.md``
    says); stops at a missing node or a cycle, so no relationship is ever invented."""
    if lineage.relation == "same":
        return [] if child == of else None
    depth = 1 if lineage.relation == "child_of" else lineage.max_depth
    if child == of:
        return [] if lineage.relation == "descendant_of" and lineage.include_self else None
    path: list[Any] = []
    seen = {child}
    current = graph.get(child)
    for _ in range(depth or 0):
        if current is None:
            return None
        parent_id = current.parent_process_instance_id
        if parent_id is None or parent_id in seen:
            return None
        if parent_id == of:
            return path
        seen.add(parent_id)
        current = graph.get(parent_id)
        if current is None:
            return None
        path.append(current)
    return None


# ---------------------------------------------------------------------------------------------- threshold helpers
_UNUSABLE: Final = object()           # a value that is present but cannot be counted


def _canonical_value(event: HostEvent, path: str) -> Any:
    """The countable key of ``path`` on ``event``: None when absent (never counted, like a predicate on a missing
    value), ``_UNUSABLE`` when present but not countable, else a hashable, type-tagged key compared like ``equals``:
    IP fields as addresses, Windows strings case-folded with ``\\`` as ``/``, Linux strings exactly, numbers by value
    (so 1 and 1.0 are one value), booleans apart from numbers (``True`` is not 1). Non-finite numbers, unparsable
    addresses and containers (lists, mappings from ``attributes``) are unusable. Values are kept exactly, not hashed."""
    value = get_field(event, path)
    if value is None:
        return None
    if isinstance(value, bool):
        return ("b", value)
    if isinstance(value, (int, float)):
        return ("n", value) if not isinstance(value, float) or math.isfinite(value) else _UNUSABLE
    if isinstance(value, str):
        if path in _IP_FIELDS:
            address = _ip(value)                                    # as (version, integer): equal exactly when the
            return _UNUSABLE if address is None else ("ip", address.version, int(address))   # addresses are; cheap to hash
        return ("s", _fold(value) if event.os == "windows" else value)
    return _UNUSABLE


def _thin(witnesses: list[_Candidate], window_ms: int) -> None:
    """Remove, in place, every MIDDLE witness whose two neighbours are at most ``window_ms`` apart.

    Safe for window membership in any arrival order: an inclusive window of length W that contains a removed witness
    must contain one of its neighbours, or the neighbours would be more than W apart. The first and last witnesses are
    never removed, so the latest occurrence of a value always survives. Afterwards any three consecutive witnesses span
    more than W, which bounds how many a time span can hold (module docstring, "Threshold rules").
    """
    i = 1
    while i < len(witnesses) - 1:
        if witnesses[i + 1].t_ms - witnesses[i - 1].t_ms <= window_ms:
            del witnesses[i]
            i = max(1, i - 1)
        else:
            i += 1


def _best_window(values: Mapping[Any, tuple[_Candidate, ...]], t_ms: int, window_ms: int) -> tuple[int, int]:
    """``(count, x)`` for the inclusive windows ``[x - W, x]`` that contain ``t_ms`` (so ``t_ms <= x <= t_ms + W``):
    the largest number of values with a retained witness inside, and the LATEST ``x`` reaching it (the most recent
    evidence). A value is present at ``x`` when one of its witnesses lies in ``[x - W, x]``, that is when ``x`` falls in
    some ``[p, p + W]``; the union of those intervals per value is swept once. ``(0, t_ms)`` when nothing is present."""
    low, high = t_ms, t_ms + window_ms
    deltas: dict[int, int] = {}
    for witnesses in values.values():
        start = end = None
        for witness in witnesses:                                   # sorted by time, so intervals come in start order
            a, b = max(witness.t_ms, low), min(witness.t_ms + window_ms, high)
            if a > b:
                continue
            if start is not None and a <= end + 1:
                end = max(end, b)
                continue
            if start is not None:
                deltas[start] = deltas.get(start, 0) + 1
                deltas[end + 1] = deltas.get(end + 1, 0) - 1
            start, end = a, b
        if start is not None:
            deltas[start] = deltas.get(start, 0) + 1
            deltas[end + 1] = deltas.get(end + 1, 0) - 1
    best, best_x, count = 0, t_ms, 0
    positions = sorted(deltas)
    for n, position in enumerate(positions):
        count += deltas[position]
        if position > high:
            break
        segment_end = min(positions[n + 1] - 1 if n + 1 < len(positions) else high, high)
        if count > 0 and count >= best:                             # ">=" keeps the latest segment among ties
            best, best_x = count, segment_end
    return best, best_x


def _witnesses_at(values: Mapping[Any, tuple[_Candidate, ...]], x: int, window_ms: int) -> list[_Candidate]:
    """For every value present in ``[x - W, x]``, its latest retained witness there (one per value)."""
    found = []
    for witnesses in values.values():
        witness = next((w for w in reversed(witnesses) if x - window_ms <= w.t_ms <= x), None)
        if witness is not None:
            found.append(witness)
    return found


def _witnesses_needed(window_ms: int, lateness_ms: int) -> int | None:
    """Witnesses per value that guarantee no needed witness is removed while every event lies within ``lateness_ms``
    of the watermark M: needed ones lie in ``[M - L - W, M + L]``, a span ``D = 2L + W`` that a thinned list fills with
    at most ``2 * ceil(D / W)`` witnesses, plus one slot for the witness being inserted. None for a window under 1 ms."""
    if window_ms < 1:
        return None
    return 2 * -(-(2 * lateness_ms + window_ms) // window_ms) + 1


@dataclass(frozen=True)
class _ThresholdState:
    """One counting key's state, replaced as a whole at commit (copy-on-write, so a failed prepare leaves no trace)."""

    values: Mapping[Any, tuple[_Candidate, ...]]   # value key -> witnesses sorted by (t_ms, rank)
    newest_ms: int                                  # the newest witness time of the key


class RuleEngine:
    """Deterministic rule engine. See the module docstring for the calling contract and policies."""

    def __init__(self, rules: RuleSet | Iterable[Rule], *, limits: EngineLimits | None = None,
                 regex_backend: RegexBackend | None = None, strict: bool = False,
                 clock: Callable[[], datetime] | None = None, endpoint_id: str | None = None,
                 root_stop_binaries: Collection[str] = DEFAULT_ROOT_STOP_BINARIES) -> None:
        if limits is not None and not isinstance(limits, EngineLimits):
            raise TypeError("limits must be an EngineLimits")
        if regex_backend is not None:
            if not callable(getattr(regex_backend, "search", None)):
                raise TypeError("regex_backend must provide search(pattern, text)")
            if getattr(regex_backend, "enforces_time_limit", False) is not True:
                raise TypeError("regex_backend must declare enforces_time_limit = True: no approved production backend "
                                "exists yet and an arbitrary callable is never trusted with attacker-controlled text")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be a callable returning a timezone-aware datetime")
        if endpoint_id is not None and (not isinstance(endpoint_id, str) or not endpoint_id
                                        or not set(endpoint_id) <= _ENDPOINT_CHARS):
            raise ValueError(f"endpoint_id must be a lowercase slug (a-z, 0-9, -), got {endpoint_id!r}")
        self.limits: Final = limits or EngineLimits()
        self.strict: Final = strict
        self.root_stop_binaries: Final = _normalize_stop_list(root_stop_binaries)
        self._regex_backend = regex_backend
        self._clock = clock
        self._endpoint_id = endpoint_id
        self._os: str | None = None

        if isinstance(rules, RuleSet):
            candidates, self.load_errors = list(rules.rules), tuple(rules.errors)
        else:
            candidates, self.load_errors = list(rules), ()
        for rule in candidates:
            if not isinstance(rule, Rule):
                raise TypeError(f"rules must be validated Rule objects, got {type(rule).__name__}")
        ids = [rule.id for rule in candidates]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate rule ids: " + ", ".join(sorted({i for i in ids if ids.count(i) > 1})))

        enabled: list[Rule] = []
        disabled: list[DisabledRule] = []
        for rule in sorted(candidates, key=lambda r: r.id):
            reasons = self._disable_reasons(rule)
            if reasons:
                disabled.append(DisabledRule(rule.id, reasons[0][0], "; ".join(text for _, text in reasons)))
            else:
                enabled.append(rule)
        self.enabled_rules: Final = tuple(enabled)
        self.disabled_rules: Final = tuple(disabled)

        self._check_candidate_capacity()
        self._index = self._build_index()
        self._singles = self._build_singles()
        self._sequences = self._build_sequences()
        self._window_ms = {rule.id: round(rule.context.incident_window_seconds * 1000) for rule in self.enabled_rules}
        self._sequence_window_ms = {rule.id: round(rule.window_seconds * 1000)
                                    for rule in self.enabled_rules if rule.kind == "sequence"}
        self._step_index = {rule.id: {step.name: i for i, step in enumerate(rule.steps)}
                            for rule in self.enabled_rules if rule.kind == "sequence"}
        self._thresholds = self._build_thresholds()
        self._threshold_window_ms = {rule.id: round(rule.threshold.window_seconds * 1000)
                                     for rule in self.enabled_rules if rule.kind == "threshold"}
        self._lateness_ms: Final = self.limits.threshold_lateness_seconds * 1000
        # Runtime state starts empty and only ever grows to its limit:
        self._seen: OrderedDict[str, None] = OrderedDict()                    # duplicate horizon (max_seen_events)
        # (rule, root) -> (last_ms, expires_ms), least recently updated first; expired entries stay until replaced/removed
        self._suppression: OrderedDict[tuple[str, str], tuple[int, int]] = OrderedDict()
        # (rule id, step index) -> event id -> candidate, in insertion order; at most max_candidates_per_step each. The
        # store deduplicates event ids itself (first arrival wins), so it stays correct after an id leaves _seen.
        self._candidates: dict[tuple[str, int], OrderedDict[str, _Candidate]] = {}
        # (rule id, counting process_instance_id, group key) -> its state, least recently updated first.
        self._threshold: OrderedDict[tuple[str, str, Any], _ThresholdState] = OrderedDict()
        self._newest_ms: int | None = None
        self._threshold_floor: int | None = None    # a lower bound on newest_ms + window over the stored keys, or None                                    # newest accepted event time (watermark)
        self._counters = dict.fromkeys(_COUNTERS, 0)
        self._report_startup()

    # -- startup -----------------------------------------------------------------------------------
    def _disable_reasons(self, rule: Rule) -> list[tuple[str, str]]:
        reasons: list[tuple[str, str]] = []
        if self._regex_backend is None:
            where = _regex_locations(rule)
            if where:
                reasons.append(("regex_backend_unavailable",
                                f"uses regex at {', '.join(where)} and no safe RegexBackend is available (fail closed)"))
        spec = rule.threshold
        if spec is None:
            return reasons
        limits = self.limits
        if spec.min_distinct > limits.max_values_per_key:
            reasons.append(("min_distinct_exceeds_limit",
                            f"min_distinct {spec.min_distinct} exceeds max_values_per_key "
                            f"{limits.max_values_per_key}, so it could never fire"))
        if spec.scope.kind != "process":
            reasons.append(("threshold_scope_unsupported",
                            f"scope lineage({spec.scope.depth}) has no agreed meaning yet (fail closed)"))
        if spec.group_by == spec.distinct_field and spec.min_distinct > 1:
            reasons.append(("threshold_never_fires",
                            f"distinct_field equals group_by, so a group never has more than 1 value "
                            f"(min_distinct {spec.min_distinct})"))
        if spec.min_distinct + 1 > limits.max_threshold_bindings:
            reasons.append(("threshold_bindings_too_small",
                            f"min_distinct {spec.min_distinct} plus the trigger exceeds max_threshold_bindings "
                            f"{limits.max_threshold_bindings}, so a match could not prove its threshold"))
        window_ms = round(spec.window_seconds * 1000)
        needed = _witnesses_needed(window_ms, limits.threshold_lateness_seconds * 1000)
        if needed is None or needed > limits.max_witnesses_per_value:
            reasons.append(("threshold_witness_capacity",
                            f"window {window_ms} ms with threshold_lateness_seconds {limits.threshold_lateness_seconds} "
                            f"needs {'unbounded' if needed is None else needed} witnesses per value, but "
                            f"max_witnesses_per_value is {limits.max_witnesses_per_value}"))
        return reasons

    def _check_candidate_capacity(self) -> None:
        slots = sum(len(rule.steps) for rule in self.enabled_rules if rule.kind == "sequence") * self.limits.max_candidates_per_step
        if slots > self.limits.max_total_candidate_events:
            raise RuleEngineError(f"the enabled sequence rules need {slots} candidate slots but max_total_candidate_events "
                                  f"is {self.limits.max_total_candidate_events}; raise the limit or reduce the rules",
                                  self.disabled_rules, self.load_errors)

    def _build_index(self) -> Mapping[tuple[str, str], tuple[IndexEntry, ...]]:
        index: dict[tuple[str, str], list[IndexEntry]] = {}
        for rule in self.enabled_rules:                              # rule ids ascending, steps in rule order
            if rule.kind == "threshold":
                listens = [(None, None, rule.threshold.event_type)]
            else:
                listens = [(i, step.name, step.event_type) for i, step in enumerate(rule.steps)]
            for os_name in sorted(rule.os):
                for step_index, step_name, event_type in listens:
                    index.setdefault((os_name, event_type), []).append(IndexEntry(rule.id, rule.kind, step_index, step_name))
        return MappingProxyType({key: tuple(index[key]) for key in sorted(index)})

    def _build_singles(self) -> Mapping[tuple[str, str], tuple[tuple[Rule, Step], ...]]:
        singles: dict[tuple[str, str], list[tuple[Rule, Step]]] = {}
        for rule in self.enabled_rules:
            if rule.kind == "single":
                step = rule.steps[0]
                for os_name in sorted(rule.os):
                    singles.setdefault((os_name, step.event_type), []).append((rule, step))
        return MappingProxyType({key: tuple(singles[key]) for key in sorted(singles)})

    def _build_sequences(self) -> Mapping[tuple[str, str], tuple[tuple[Rule, tuple[int, ...]], ...]]:
        """(os, event type) -> the sequence rules with steps of that type, in rule-id order, and those step indexes."""
        sequences: dict[tuple[str, str], list[tuple[Rule, tuple[int, ...]]]] = {}
        for rule in self.enabled_rules:                              # rule ids ascending
            if rule.kind != "sequence":
                continue
            for os_name in sorted(rule.os):
                for event_type in sorted({step.event_type for step in rule.steps}):
                    indexes = tuple(i for i, step in enumerate(rule.steps) if step.event_type == event_type)
                    sequences.setdefault((os_name, event_type), []).append((rule, indexes))
        return MappingProxyType({key: tuple(sequences[key]) for key in sorted(sequences)})

    def _build_thresholds(self) -> Mapping[tuple[str, str], tuple[Rule, ...]]:
        """(os, event type) -> the threshold rules counting that event type, in rule-id order."""
        thresholds: dict[tuple[str, str], list[Rule]] = {}
        for rule in self.enabled_rules:                              # rule ids ascending
            if rule.kind == "threshold":
                for os_name in sorted(rule.os):
                    thresholds.setdefault((os_name, rule.threshold.event_type), []).append(rule)
        return MappingProxyType({key: tuple(thresholds[key]) for key in sorted(thresholds)})

    def _report_startup(self) -> None:
        for item in self.disabled_rules:
            log.error("rule disabled at startup: %s: %s", item.rule_id, item.reason)
        for error in self.load_errors:
            log.error("rule rejected at load and not enabled: %s", error)
        if not self.enabled_rules:
            log.warning("the rule engine has no enabled rules: nothing will be detected")
        log.info("rule engine ready: %d enabled, %d disabled, %d rejected at load", len(self.enabled_rules),
                 len(self.disabled_rules), len(self.load_errors))
        if self.strict and (self.disabled_rules or self.load_errors or not self.enabled_rules):
            parts = [f"{d.rule_id} disabled: {d.reason}" for d in self.disabled_rules]
            parts += [f"rejected at load: {e}" for e in self.load_errors]
            if not self.enabled_rules and not parts:
                parts.append("no rules were given")
            message = "strict startup refused: " + " | ".join(parts)
            log.error(message)
            raise RuleEngineError(message, self.disabled_rules, self.load_errors)

    # -- introspection -----------------------------------------------------------------------------
    @property
    def endpoint_id(self) -> str | None:
        return self._endpoint_id

    def index_for(self, os_name: str, event_type: str) -> tuple[IndexEntry, ...]:
        """The enabled rule steps that listen to ``event_type`` on ``os_name``, in a deterministic order."""
        return self._index.get((os_name, event_type), ())

    def state_bounds(self) -> Mapping[str, int]:
        """Upper bounds, in ITEM COUNTS, that the implementation enforces for this rule set. Not byte estimates."""
        limits = self.limits
        sequence_steps = sum(len(rule.steps) for rule in self.enabled_rules if rule.kind == "sequence")
        has_threshold = any(rule.kind == "threshold" for rule in self.enabled_rules)
        return MappingProxyType({
            "candidate_events": sequence_steps * limits.max_candidates_per_step,
            "threshold_keys": limits.max_threshold_keys if has_threshold else 0,
            "threshold_value_records": limits.max_threshold_keys * limits.max_values_per_key if has_threshold else 0,
            "threshold_witnesses": (limits.max_threshold_keys * limits.max_values_per_key * limits.max_witnesses_per_value
                                    if has_threshold else 0),
            "suppression_entries": limits.max_suppression_entries if self.enabled_rules else 0,
            "seen_event_ids": limits.max_seen_events if self.enabled_rules else 0,
        })

    def state_sizes(self) -> Mapping[str, int]:
        """How many items each runtime structure retains now. Structures a later step adds start at zero.

        These are retained items, not live ones: ``suppression_entries`` includes entries that have expired relative to a
        later event and have not been replaced or removed, and ``candidate_events`` counts sequence candidates in all
        step stores (one event counts once per step it satisfies), whatever their age. The three threshold sizes use the
        names of their ``state_bounds()`` entries.
        """
        states = self._threshold.values()
        return MappingProxyType({"seen_events": len(self._seen), "suppression_entries": len(self._suppression),
                                 "candidate_events": sum(len(store) for store in self._candidates.values()),
                                 "threshold_keys": len(self._threshold),
                                 "threshold_value_records": sum(len(s.values) for s in states),
                                 "threshold_witnesses": sum(len(w) for s in states for w in s.values.values())})

    def stats(self) -> EngineStats:
        return EngineStats(**self._counters, rules_enabled=len(self.enabled_rules),
                           rules_disabled=len(self.disabled_rules), rules_rejected_at_load=len(self.load_errors))

    @property
    def arrival_count(self) -> int:
        """Number of accepted events so far: the arrival rank that orders equal timestamps."""
        return self._counters["events_evaluated"]

    # -- evaluation --------------------------------------------------------------------------------
    def _skip(self, disposition: Disposition, counter: str, why: str, warn: bool = True) -> EngineResult:
        self._counters[counter] += 1
        if warn and (self._counters[counter] == 1 or self._counters[counter] % _WARN_EVERY == 0):
            _log_safely(logging.WARNING, "event skipped (%s, %d so far): %s", disposition, self._counters[counter], why)
        return EngineResult(disposition=disposition)

    def evaluate(self, graph: ProcessGraph, event: HostEvent) -> EngineResult:
        """Run one event, already applied to ``graph``, through the safeguards and then the single and sequence rules.

        ``disposition`` reports what happened to the event. Checks, in order: identity and endpoint isolation, future
        timestamp (live mode), whether any enabled rule listens to it, presence of its process in the graph,
        duplicate id (best effort, see the module docstring). An accepted event is evaluated against every enabled
        ``single``, ``sequence`` and ``threshold`` rule of its OS and event type; results are in rule-id order. Each
        qualifying detection is either a new ``EngineMatch`` or, while its suppression entry has not expired at the
        detection's time, a ``SuppressedMatch``. An exception from a regex backend propagates (a defect is not hidden).

        Exception safety: evaluation is prepared first and committed afterwards. An exception raised before the commit
        leaves suppression state, sequence candidates, threshold state, detection counters, the seen record and the engine's identity untouched (only
        ``events_received`` counts the call), so the same event can be retried. A skipped event differs: its skip counter
        advances before its diagnostic is logged. Diagnostics are logged only after the state is recorded, and a logging
        handler or filter that raises ``Exception`` is ignored (see ``_log_safely``).

        The commit and the bookkeeping after it are not a transaction. ``MemoryError``, ``KeyboardInterrupt`` and
        ``SystemExit`` are not suppressed; one raised during those updates may leave them partly applied, and one raised
        at any point after the commit began loses this call's results. A retry cannot be relied on to recover them: it
        reports ``duplicate`` if the id was recorded, and otherwise a detection whose suppression entry was already
        written (and is still retained) comes back as a ``SuppressedMatch``. No atomicity is claimed from the commit
        onwards, nor against process termination.
        """
        self._counters["events_received"] += 1
        now_ms: int | None = None
        if not event.process_instance_id.startswith(f"{event.endpoint_id}:"):
            return self._skip("bad_identity", "events_rejected_bad_identity",
                              f"process_instance_id {event.process_instance_id!r} is not prefixed with {event.endpoint_id!r}")
        if self._endpoint_id is not None and event.endpoint_id != self._endpoint_id:
            return self._skip("foreign", "events_rejected_foreign",
                              f"endpoint {event.endpoint_id!r}, this engine serves {self._endpoint_id!r}")
        if self._os is not None and event.os != self._os:
            return self._skip("foreign", "events_rejected_foreign", f"os {event.os!r}, this engine serves {self._os!r}")
        if self._clock is not None:
            now = self._clock()
            if now.tzinfo is None:
                raise ValueError("clock must return a timezone-aware datetime")
            now_ms = _to_ms(now)
            if _to_ms(parse_utc(event.timestamp_utc)) > now_ms + self.limits.max_future_skew_seconds * 1000:
                return self._skip("future", "events_ignored_future",
                                  f"{event.event_id} is stamped {event.timestamp_utc}, beyond the allowed clock skew")
        # No rule for this (os, event type) is checked first: such an event can never cost a detection, so it is
        # activity, even when its process was never seen: the exit of a process whose start the sensor did not report
        # (started before the capture, or a child forked without exec, for which Tetragon reports an exit but no start).
        if not self.index_for(event.os, event.event_type):
            return self._skip("no_rules", "events_ignored_no_rules", "", warn=False)
        if graph.get(event.process_instance_id) is None:
            return self._skip("not_in_graph", "events_ignored_not_in_graph",
                              f"{event.event_id}: its process is not in the graph (was graph.apply called first?)",
                              warn=event.event_type != "process_exit")
        if event.event_id in self._seen:
            return self._skip("duplicate", "events_ignored_duplicate", "", warn=False)

        matches, suppressed, warnings = self._evaluate_rules(graph, event, now_ms)

        # TODO(A8): recover from a fatal error after the commit: the results are lost and a retry may not restore them.
        if self._endpoint_id is None:                                   # only an accepted event may fix the identity
            self._endpoint_id = event.endpoint_id
        self._os = event.os
        t_ms = _to_ms(parse_utc(event.timestamp_utc))
        self._newest_ms = t_ms if self._newest_ms is None else max(self._newest_ms, t_ms)
        self._seen[event.event_id] = None
        if len(self._seen) > self.limits.max_seen_events:
            self._seen.popitem(last=False)
            self._counters["seen_evicted"] += 1
        self._counters["events_evaluated"] += 1
        for message, args in warnings:                                  # state is final: only now may logging run
            _log_safely(logging.WARNING, message, *args)
        return EngineResult(tuple(matches), tuple(suppressed))

    # -- single and sequence rules -----------------------------------------------------------------
    def _evaluate_rules(self, graph: ProcessGraph, event: HostEvent, now_ms: int | None = None
                        ) -> tuple[list[EngineMatch], list[SuppressedMatch], list[tuple[str, tuple[object, ...]]]]:
        """Returns the matches, the suppressed repeats, and the warnings (message, args) the caller logs afterwards."""
        matches: list[EngineMatch] = []
        suppressed: list[SuppressedMatch] = []
        warnings: list[tuple[str, tuple[object, ...]]] = []
        singles = self._singles.get((event.os, event.event_type), ())
        sequences = self._sequences.get((event.os, event.event_type), ())
        thresholds = self._thresholds.get((event.os, event.event_type), ())
        if not singles and not sequences and not thresholds:
            return matches, suppressed, warnings
        seeded = event.event_type == "process_start" and _is_seeded_placeholder_start(event)
        node = graph.get(event.process_instance_id)                     # present: evaluate() checked
        moment = parse_utc(event.timestamp_utc)
        t_ms = _to_ms(moment)
        inferred = (event.event_id,) if _is_inferred(event) else ()

        # Phase 1 - prepare. The work a defect could break (predicates, which may run a regex backend; the sequence
        # search; root selection; building the result objects) happens here, and nothing in the engine is mutated: an
        # exception leaves no trace beyond events_received, so a retry of the same event behaves as if the failed call
        # never happened. Both possible results are built because whether a hit is new or a repeat is only known when it
        # is committed. The search only reads the candidate stores; the event joins them in phase 2.
        prepared: list[tuple[str, tuple[str, str], int, int, EngineMatch, SuppressedMatch]] = []
        skipped_placeholders = 0
        inserts: list[tuple[tuple[str, int], _Candidate, int]] = []    # (store key, candidate, rule window in ms)
        losses: list[str] = []                                          # counter names, one per failed (rule, event)
        for rule, step in singles:                                      # rule ids ascending
            if not evaluate_where(step.where, event, regex_backend=self._regex_backend):
                continue
            if seeded:                                                  # a synthetic start was never observed
                skipped_placeholders += 1
                continue
            root = _select_root(graph, node, rule.context.max_ancestors, self.root_stop_binaries)
            bindings, bound = {step.name: event.event_id}, {step.name: event}
            fresh = EngineMatch(
                rule=rule, bindings=bindings, events=bound, root_process_instance_id=root.process_id, matched_at=moment,
                trigger_event_id=event.event_id, process_by_step={step.name: node.process_instance_id},
                placeholder_process_ids=(node.process_instance_id,) if node.placeholder else (),
                identity_inferred_event_ids=inferred,
                root_parent_is_placeholder=root.parent_is_placeholder, root_parent_missing=root.parent_missing,
                response_target_process_id=node.process_instance_id if rule.response is not None else None)
            repeat = _engine_repeat(rule=rule, root_process_instance_id=root.process_id, matched_at=moment,
                                     trigger_event_id=event.event_id, bindings=bindings, events=bound, match=fresh)
            prepared.append((rule.id, (rule.id, root.process_id), t_ms, self._window_ms[rule.id], fresh, repeat))

        rank = self._counters["events_evaluated"]                       # this event's arrival rank once accepted
        anchor = _Candidate(event, t_ms, rank)
        for rule, step_indexes in sequences:                            # rule ids ascending
            satisfied = [i for i in step_indexes
                         if evaluate_where(rule.steps[i].where, event, regex_backend=self._regex_backend)]
            if not satisfied:
                continue
            if seeded:                                                  # never a candidate, never an anchor
                skipped_placeholders += 1
                continue
            window_ms = self._sequence_window_ms[rule.id]
            inserts += [((rule.id, i), anchor, window_ms) for i in satisfied]
            roots, missed = self._enumerate_sequence(graph, rule, satisfied, anchor)
            losses += sorted(missed)                                    # also when some roots were found
            for binding, root in roots:                                 # one per distinct root, in discovery order
                fresh, repeat, latest_ms = self._sequence_results(graph, rule, binding, root, event.event_id)
                prepared.append((rule.id, (rule.id, root.process_id), latest_ms, self._window_ms[rule.id], fresh, repeat))

        newest = t_ms if self._newest_ms is None else max(self._newest_ms, t_ms)
        watermark = newest if now_ms is None else min(newest, now_ms)  # live: a future-dated event cannot advance it
        plans: list[tuple[tuple[str, str, Any], _ThresholdState, int]] = []
        for rule in thresholds:                                         # rule ids ascending
            spec = rule.threshold
            if not evaluate_where(spec.where, event, regex_backend=self._regex_backend):
                continue
            if seeded:                                                  # a synthetic start is never counted
                skipped_placeholders += 1
                continue
            value = _canonical_value(event, spec.distinct_field)
            group = _canonical_value(event, spec.group_by) if spec.group_by is not None else ("all",)
            if value is None or group is None:                          # missing never counts (not a loss)
                continue
            if value is _UNUSABLE or group is _UNUSABLE:
                losses.append("threshold_values_unusable")
                continue
            window_ms = self._threshold_window_ms[rule.id]
            if t_ms < watermark - self._lateness_ms:
                losses.append("threshold_events_late")
            elif t_ms > watermark + self._lateness_ms:
                losses.append("threshold_events_ahead")
            key = (rule.id, event.process_instance_id, group)
            dead_before = watermark - self._lateness_ms - window_ms
            state, removals = self._threshold_insert(key, value, anchor, window_ms, dead_before)
            losses += removals
            plans.append((key, state, dead_before))
            count, x = _best_window(state.values, t_ms, window_ms)
            if count < spec.min_distinct:
                continue
            fresh, repeat, latest_ms, truncated = self._threshold_results(graph, rule, node, state.values, x, count, anchor)
            if truncated:
                losses.append("threshold_bindings_truncated")
            # Threshold suppression is per (rule, counting process) as RULE-FORMAT.md states; the root is reported apart.
            prepared.append((rule.id, (rule.id, event.process_instance_id), latest_ms, self._window_ms[rule.id], fresh,
                             repeat))
        prepared.sort(key=lambda item: item[0])                         # rule-id order; stable within a rule

        # Phase 2 - commit. Only dictionary and counter bookkeeping on values prepared above; no predicate, graph,
        # object construction or logging runs here (warnings are returned and logged after the event is recorded). It is
        # not atomic: a fatal exception such as MemoryError can still interrupt it part way (see evaluate).
        self._counters["placeholder_starts_skipped"] += skipped_placeholders
        for key, state, dead_before in plans:
            losses += self._threshold_commit(key, state, dead_before)
        for name in losses:
            self._counters[name] += 1
            if name == "sequence_searches_exhausted" and (self._counters[name] == 1 or self._counters[name] % _WARN_EVERY == 0):
                warnings.append(("sequence search stopped at max_search_nodes (%d) before it ended (%d so far); a "
                                 "detection, or another root, may have been missed",
                                 (self.limits.max_search_nodes, self._counters[name])))
            elif name.startswith("threshold_") and name.endswith("_evicted") and (
                    self._counters[name] == 1 or self._counters[name] % _WARN_EVERY == 0):
                warnings.append(("threshold state is full: %s (%d so far); a detection may be missed",
                                 (name, self._counters[name])))
        for store_key, candidate, window_ms in inserts:
            evicted_so_far = self._store_candidate(store_key, candidate, window_ms)
            if evicted_so_far is not None:
                warnings.append(("sequence candidate store %s step %d is full (%d events): an in-window candidate was "
                                 "evicted (%d so far); a detection may be missed",
                                 (store_key[0], store_key[1], self.limits.max_candidates_per_step, evicted_so_far)))
        for _, key, hit_ms, window_ms, fresh, repeat in prepared:
            repeat_hit, evicted_so_far = self._register_hit(key, hit_ms, window_ms)
            if evicted_so_far is not None:
                warnings.append(("suppression state is full (%d entries): a live entry was evicted (%d so far); "
                                 "repeats of that detection may fire again",
                                 (self.limits.max_suppression_entries, evicted_so_far)))
            if repeat_hit:
                self._counters["matches_suppressed"] += 1
                suppressed.append(repeat)
            else:
                self._counters["matches_emitted"] += 1
                matches.append(fresh)
        return matches, suppressed, warnings

    # -- sequence rules ----------------------------------------------------------------------------
    def _candidate_pools(self, graph: ProcessGraph, rule: Rule, anchor_index: int, anchor: _Candidate
                         ) -> tuple[dict[int, list[_Candidate]] | None, set[str]]:
        """The candidates each other step may take with ``anchor`` at ``anchor_index``, best first, and the
        coverage-loss names that apply. None when some step has no candidate at all: then no binding exists at this
        anchor position, so limits on the other steps cost nothing (only a candidate skipped because its process left
        the graph can explain that empty step)."""
        window = self._sequence_window_ms[rule.id]
        ordered = bool(rule.ordered)
        limit = self.limits.max_search_candidates
        missed: set[str] = set()
        pools: dict[int, list[_Candidate]] = {}
        for i in range(len(rule.steps)):
            if i == anchor_index:
                continue
            pool, skipped = [], False
            for candidate in self._candidates.get((rule.id, i), {}).values():
                if candidate.event.event_id == anchor.event.event_id or abs(candidate.t_ms - anchor.t_ms) > window:
                    continue
                if ordered and (candidate.key < anchor.key) != (i < anchor_index):
                    continue
                if graph.get(candidate.event.process_instance_id) is None:     # its process left the graph
                    skipped = True
                    continue
                pool.append(candidate)
            if not pool:
                return None, {"sequence_candidates_unavailable"} if skipped else set()
            if skipped:
                missed.add("sequence_candidates_unavailable")
            pool.sort(key=lambda c: (abs(c.t_ms - anchor.t_ms), -c.rank))     # nearest in time, then latest arrival
            if len(pool) > limit:
                missed.add("sequence_searches_truncated")
                del pool[limit:]
            pools[i] = pool
        return pools, missed

    def _enumerate_sequence(self, graph: ProcessGraph, rule: Rule, anchor_indexes: list[int], anchor: _Candidate
                            ) -> tuple[list[tuple[dict[int, _Candidate], _Root]], set[str]]:
        """Every distinct root ``rule`` detects with ``anchor``, each with its preferred binding; never mutates.

        Anchor positions are tried in step order and, per step, candidates best first (``_candidate_pools``), so the
        first complete binding found for a root is its preferred one; later bindings for the same root are dropped. One
        ``max_search_nodes`` budget covers every anchor position of this (rule, event). Returns ``(roots, missed)``:
        ``(binding, root)`` pairs in discovery order, and the coverage-loss counter names that apply even when some
        roots were found (budget exhausted, candidates truncated, candidates whose process left the graph).

        In an ordered rule the earliest bound event is always step 0's, so its candidate fixes the root: a step-0
        candidate whose root is already found is skipped, and the first completion below it ends that subtree. An
        unordered rule has no such shortcut; equivalent bindings are deduplicated when they complete.
        """
        ordered = bool(rule.ordered)
        roots: dict[str, tuple[dict[int, _Candidate], _Root]] = {}
        missed: set[str] = set()
        budget = [self.limits.max_search_nodes]

        def root_of(candidate: _Candidate) -> _Root:
            return _select_root(graph, graph.get(candidate.event.process_instance_id), rule.context.max_ancestors,
                                self.root_stop_binaries)

        try:
            for anchor_index in anchor_indexes:
                if ordered and anchor_index == 0 and root_of(anchor).process_id in roots:
                    continue                     # this position can only find a root already found
                pools, why = self._candidate_pools(graph, rule, anchor_index, anchor)
                missed |= why
                if pools is not None:
                    self._bind_sequence(graph, rule, anchor_index, anchor, pools, roots, budget, root_of)
        except _SearchExhausted:
            missed.add("sequence_searches_exhausted")
        return list(roots.values()), missed

    def _bind_sequence(self, graph: ProcessGraph, rule: Rule, anchor_index: int, anchor: _Candidate,
                       pools: Mapping[int, list[_Candidate]], roots: dict[str, tuple[dict[int, _Candidate], _Root]],
                       budget: list[int], root_of: Callable[[_Candidate], _Root]) -> None:
        """Depth-first search over ``pools`` in rule-step order, recording the first binding of each new root.
        Each candidate examined costs one unit of ``budget``; ``_SearchExhausted`` is raised only when another
        candidate would have to be examined after it reached zero, so a search that ends exactly at the budget is
        complete."""
        window = self._sequence_window_ms[rule.id]
        ordered = bool(rule.ordered)
        order = [i for i in range(len(rule.steps)) if i != anchor_index]
        assigned: dict[int, _Candidate] = {anchor_index: anchor}

        def fits(i: int, candidate: _Candidate) -> bool:
            if any(other.event.event_id == candidate.event.event_id for other in assigned.values()):
                return False                     # one event binds one step
            times = [other.t_ms for other in assigned.values()]
            if max(*times, candidate.t_ms) - min(*times, candidate.t_ms) > window:
                return False
            if ordered and any((j < i) != (other.key < candidate.key) for j, other in assigned.items()):
                return False
            trial = {**assigned, i: candidate}
            for s, step in enumerate(rule.steps):
                if step.lineage is None:
                    continue
                t = self._step_index[rule.id][step.lineage.of]
                if i not in (s, t) or s not in trial or t not in trial:
                    continue
                if _lineage_path(graph, trial[s].event.process_instance_id, trial[t].event.process_instance_id,
                                 step.lineage) is None:
                    return False
            return True

        def bind(position: int) -> bool:
            """True once a complete binding was reached below; in an ordered rule that settles the root of the step-0
            candidate (or of the anchor at step 0), so the levels below step 0 stop exploring."""
            if position == len(order):
                binding = dict(assigned)
                root = root_of(min(binding.values(), key=lambda c: c.key))     # the earliest bound event's process
                roots.setdefault(root.process_id, (binding, root))            # the first, preferred, binding wins
                return True
            i = order[position]
            for candidate in pools[i]:
                if budget[0] <= 0:
                    raise _SearchExhausted
                budget[0] -= 1
                if not fits(i, candidate):
                    continue
                if ordered and i == 0 and root_of(candidate).process_id in roots:
                    continue                     # every binding below would give a root already found
                assigned[i] = candidate
                complete = bind(position + 1)
                del assigned[i]
                if complete and ordered and i != 0:
                    return True                  # the root is fixed above this level
            return False

        bind(0)                                  # each lineage edge is checked when its second end is bound

    def _sequence_results(self, graph: ProcessGraph, rule: Rule, found: Mapping[int, _Candidate], root: _Root,
                          trigger_id: str) -> tuple[EngineMatch, SuppressedMatch, int]:
        """Build both possible results of one root's binding, and return its latest bound event time in ms."""
        steps = rule.steps
        bound = {steps[i].name: found[i].event for i in range(len(steps))}
        bindings = {name: event.event_id for name, event in bound.items()}
        process_by_step = {name: event.process_instance_id for name, event in bound.items()}
        latest = max(found.values(), key=lambda c: c.key)
        placeholders: list[str] = []
        for i in range(len(steps)):                                     # placeholder bound processes, in step order
            pid = found[i].event.process_instance_id
            if graph.get(pid).placeholder and pid not in placeholders:
                placeholders.append(pid)
        for i, step in enumerate(steps):                                # then placeholders on lineage paths
            if step.lineage is None:
                continue
            t = self._step_index[rule.id][step.lineage.of]
            path = _lineage_path(graph, found[i].event.process_instance_id, found[t].event.process_instance_id,
                                 step.lineage) or []
            placeholders += [n.process_instance_id for n in path if n.placeholder and n.process_instance_id not in placeholders]
        matched_at = parse_utc(latest.event.timestamp_utc)
        target = process_by_step[rule.response.target_step] if rule.response is not None else None
        fresh = EngineMatch(
            rule=rule, bindings=bindings, events=bound, root_process_instance_id=root.process_id, matched_at=matched_at,
            trigger_event_id=trigger_id, process_by_step=process_by_step, placeholder_process_ids=tuple(placeholders),
            identity_inferred_event_ids=tuple(e.event_id for e in bound.values() if _is_inferred(e)),
            root_parent_is_placeholder=root.parent_is_placeholder, root_parent_missing=root.parent_missing,
            response_target_process_id=target)
        repeat = _engine_repeat(rule=rule, root_process_instance_id=root.process_id, matched_at=matched_at,
                                 trigger_event_id=trigger_id, bindings=bindings, events=bound, match=fresh)
        return fresh, repeat, latest.t_ms

    def _store_candidate(self, key: tuple[str, int], candidate: _Candidate, window_ms: int) -> int | None:
        """Add an accepted event to one step's store; never logs. Returns the live-eviction count when a warning is due.

        The first arrival of an event id wins. Above ``max_candidates_per_step`` the OLDEST candidate by (timestamp,
        arrival) is removed, the new one included: it is ``expired`` if it was already outside the rule window at the
        new event's time, else ``evicted`` (a detection that needed it may be missed). Nothing is removed by time alone.
        """
        store = self._candidates.setdefault(key, OrderedDict())
        if candidate.event.event_id in store:
            return None
        store[candidate.event.event_id] = candidate
        if len(store) <= self.limits.max_candidates_per_step:
            return None
        victim_id, victim = min(store.items(), key=lambda item: item[1].key)
        del store[victim_id]
        if victim.t_ms < candidate.t_ms - window_ms:
            self._counters["sequence_candidates_expired"] += 1
            return None
        self._counters["sequence_candidates_evicted"] += 1
        count = self._counters["sequence_candidates_evicted"]
        return count if count == 1 or count % _WARN_EVERY == 0 else None

    # -- threshold rules ---------------------------------------------------------------------------
    def _threshold_insert(self, key: tuple[str, str, Any], value: Any, witness: _Candidate, window_ms: int,
                          dead_before: int) -> tuple[_ThresholdState, list[str]]:
        """The key's state with ``witness`` added, as a NEW object (the engine is not touched), and the removal counter
        names. A value's witnesses are thinned, then capped at ``max_witnesses_per_value`` by removing the oldest; a new
        value at ``max_values_per_key`` removes the value whose newest witness is oldest. A removal is "expired" when the
        removed witnesses are older than ``dead_before`` (watermark - lateness - window), else "evicted"."""
        state = self._threshold.get(key)
        values = dict(state.values) if state is not None else {}
        removals: list[str] = []
        old = values.get(value, ())
        if any(w.event.event_id == witness.event.event_id for w in old):     # a redelivery: nothing new to keep
            return state, removals
        if not old and len(values) >= self.limits.max_values_per_key:
            victim = min(values, key=lambda v: values[v][-1].key)
            removals.append("threshold_values_expired" if values[victim][-1].t_ms < dead_before
                            else "threshold_values_evicted")
            del values[victim]
        witnesses = list(old)
        bisect.insort(witnesses, witness, key=lambda c: c.key)
        _thin(witnesses, window_ms)
        while len(witnesses) > self.limits.max_witnesses_per_value:     # the oldest goes; dead ones are the oldest
            removals.append("threshold_witnesses_expired" if witnesses[0].t_ms < dead_before
                            else "threshold_witnesses_evicted")
            del witnesses[0]
        values[value] = tuple(witnesses)
        return _ThresholdState(MappingProxyType(values), max(w[-1].t_ms for w in values.values())), removals

    def _threshold_results(self, graph: ProcessGraph, rule: Rule, node: Any, values: Mapping[Any, tuple[_Candidate, ...]],
                           x: int, count: int, trigger: _Candidate) -> tuple[EngineMatch, SuppressedMatch, int, bool]:
        """Both possible results for the window ending at ``x``, its latest bound time in ms, and whether the evidence
        was truncated. Bindings: one witness per counted value (its latest retained one in the window) plus the trigger,
        in (time, arrival) order. Truncation keeps the trigger and the most recent witnesses; startup guarantees
        ``min_distinct + 1 <= max_threshold_bindings``, so the kept witnesses still prove the threshold."""
        window_ms = self._threshold_window_ms[rule.id]
        chosen = {w.event.event_id: w for w in _witnesses_at(values, x, window_ms)}
        chosen.setdefault(trigger.event.event_id, trigger)
        ordered = sorted(chosen.values(), key=lambda c: c.key)
        cap = self.limits.max_threshold_bindings
        truncated = len(ordered) > cap
        if truncated:
            others = sorted((c for c in ordered if c.event.event_id != trigger.event.event_id),
                            key=lambda c: c.key, reverse=True)[:cap - 1]
            ordered = sorted([*others, chosen[trigger.event.event_id]], key=lambda c: c.key)
        names = [f"hit_{n:03d}" for n in range(1, len(ordered) + 1)]
        bindings = {name: c.event.event_id for name, c in zip(names, ordered)}
        bound = {name: c.event for name, c in zip(names, ordered)}
        pid = node.process_instance_id
        latest = ordered[-1]
        matched_at = parse_utc(latest.event.timestamp_utc)
        root = _select_root(graph, node, rule.context.max_ancestors, self.root_stop_binaries)
        fresh = EngineMatch(
            rule=rule, bindings=bindings, events=bound, root_process_instance_id=root.process_id, matched_at=matched_at,
            trigger_event_id=trigger.event.event_id, process_by_step=dict.fromkeys(names, pid),
            placeholder_process_ids=(pid,) if node.placeholder else (),
            identity_inferred_event_ids=tuple(c.event.event_id for c in ordered if _is_inferred(c.event)),
            root_parent_is_placeholder=root.parent_is_placeholder, root_parent_missing=root.parent_missing,
            counted_process_id=pid, distinct_count=count)
        repeat = _engine_repeat(rule=rule, root_process_instance_id=root.process_id, matched_at=matched_at,
                                 trigger_event_id=trigger.event.event_id, bindings=bindings, events=bound, match=fresh)
        return fresh, repeat, latest.t_ms, truncated

    def _threshold_commit(self, key: tuple[str, str, Any], state: _ThresholdState, dead_before: int) -> list[str]:
        """Store one prepared state; never logs. A new key at ``max_threshold_keys`` removes the least recently updated
        key whose newest witness is older than its own rule's dead line, else the least recently updated key."""
        removals: list[str] = []
        windows = self._threshold_window_ms
        if key not in self._threshold and len(self._threshold) >= self.limits.max_threshold_keys:
            # A key k is dead once its newest witness + its window falls before cut (watermark - lateness). The scan is
            # skipped while a known lower bound on that sum is not before cut: a key's newest witness never moves back.
            cut = dead_before + windows[key[0]]                         # dead_before was computed for key's rule
            victim = None
            if self._threshold_floor is None or self._threshold_floor < cut:
                floor = None
                for k, s in self._threshold.items():
                    expiry = s.newest_ms + windows[k[0]]
                    if expiry < cut:
                        victim = k
                        break
                    floor = expiry if floor is None else min(floor, expiry)
                if victim is None:
                    self._threshold_floor = floor
            if victim is not None:
                removals.append("threshold_keys_expired")
            else:
                victim = next(iter(self._threshold))
                removals.append("threshold_keys_evicted")
            del self._threshold[victim]
        self._threshold[key] = state
        self._threshold.move_to_end(key)
        if self._threshold_floor is not None:
            self._threshold_floor = min(self._threshold_floor, state.newest_ms + windows[key[0]])
        return removals

    def _register_hit(self, key: tuple[str, str], t_ms: int, window_ms: int) -> tuple[bool, int | None]:
        """Record a detection for ``key`` at event time ``t_ms``; never logs.

        Returns ``(repeat, evicted_so_far)``: ``repeat`` is True if the key's entry has not expired at ``t_ms``
        (suppressed); ``evicted_so_far`` is the live-eviction count when this call should be reported (first, then every
        ``_WARN_EVERY``-th), else None. "Expired" and "live" below always mean at ``t_ms``.
        """
        entry = self._suppression.get(key)
        if entry is not None and t_ms < entry[1]:                        # not expired: the window is half-open
            last = max(entry[0], t_ms)                                    # a late event never moves the window backwards
            self._suppression[key] = (last, last + window_ms)
            self._suppression.move_to_end(key)
            return True, None
        if entry is not None:                                             # expired at t_ms: a new window starts
            self._counters["suppression_expired"] += 1
            del self._suppression[key]
        self._suppression[key] = (t_ms, t_ms + window_ms)
        if len(self._suppression) > self.limits.max_suppression_entries:
            victim = next((k for k, (_, expires) in self._suppression.items() if expires <= t_ms and k != key), None)
            if victim is not None:                                        # prefer an entry that is expired at t_ms
                del self._suppression[victim]
                self._counters["suppression_expired"] += 1
            else:                                                         # live at t_ms, lost: a repeat may fire again
                self._suppression.popitem(last=False)
                self._counters["suppression_evicted"] += 1
                if self._counters["suppression_evicted"] == 1 or self._counters["suppression_evicted"] % _WARN_EVERY == 0:
                    return False, self._counters["suppression_evicted"]
        return False, None
