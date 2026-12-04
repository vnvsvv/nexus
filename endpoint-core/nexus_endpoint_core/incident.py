"""Incident builder, phase A4a (docs/02-CORRELATION.md section 4). NOT the complete incident lifecycle.

What A4a does
    Every fresh ``EngineMatch`` becomes ONE new incident. The builder copies what it needs from the process graph
    during ``process()`` (graph nodes are live objects that ``gc`` may remove later), builds a contract-valid body,
    and publishes it through frozen versions: ``flush()`` freezes at most one ``PendingVersion`` per incident and
    ``ack()`` confirms it. An incident's lifecycle ends with a closed version. Normally version 1 is open and a later
    version closes it; an incident that is already due when it is first flushed (late event, replay jump, quiet live
    host) is published as a closed version 1 only, with no intermediate open version. The server's upsert accepts
    that: it stores the first version it receives whatever its status.

What A4a does NOT do (do not wire it into a live agent)
    * No ``SuppressedMatch`` merging, no merging of several matches by root, no context added after the match, no
      orphan-repeat handling (all A4b). With ``strict=True`` (the default) a result that carries a
      ``SuppressedMatch`` raises ``IncidentBuilderError`` and changes nothing; with ``strict=False`` it is counted
      in ``repeats_unsupported`` and its evidence is NOT added anywhere.
    * No persistence, outbox or transport (A5), no response execution (A6). ``local_response`` never claims an
      outcome: a rule that requests a response is reported as ``not_requested`` with a ``detail`` saying nothing was
      submitted.
    * The class is deliberately not re-exported from the package: import it from ``nexus_endpoint_core.incident``.

Foundations for A4b (A4b-A, no change in what is published)
    * ``_prepare`` is ``_collect`` (the only code that reads the process graph and the caller's objects; it copies what
      the build needs into a ``_Snapshot``) followed by ``_build`` (the body from the snapshot alone, taking a sequence
      of matches but refusing more than one until merging exists) and the unchanged ``_preflight``. The snapshot is
      retained with the incident; nothing in A4a reads it again.
    * ``EngineResult.suppressed`` entries now carry ``.match``, the complete ``EngineMatch`` of the repeat. A4a still
      refuses (strict) or counts (non-strict) every suppressed match and does not read it.
    * Released incidents leave a bounded tombstone ``(root, close time, last version)``.

Publishing protocol (frozen versions)
    * ``flush()`` returns, per incident, the existing pending version unchanged, or freezes a new one when the
      content changed since the last acknowledged version. A ``PendingVersion`` is immutable: its ``document`` is
      the serialized bytes, built and validated once (Pydantic and JSON Schema).
    * At most one pending version per incident. Its number is the last acknowledged one plus one. State changes
      while it is pending (for example the incident becoming due to close) never touch it: they go into the next
      version, which is frozen only after the pending one is acknowledged.
    * ``ack(p)`` means: these exact bytes are durably recorded by a store that will deliver them. It is accepted
      only for the incident's current pending version (compared field by field, bytes included). Acknowledging the
      last acknowledged version again is a no-op; anything else raises and changes nothing. There is no "nack": after
      a failed or ambiguous persistence attempt the caller simply resubmits the same frozen version, which the next
      ``flush()`` returns again, so no version number is ever reused for different bytes.
    * A4a has no durable store. Tests acknowledge with test doubles. Real server delivery must wait for A5.
    * The state of an incident is released only when its closed version is acknowledged.

Incident ids (one (incident_id, version) must never name two documents)
    * The default id is ``<endpoint>:INC-<detected yyyymmddThhmmss>-<16 hex>``: 64 random bits, redrawn if in use.
    * A new id is refused while it is retained or among the last ``IncidentLimits.remembered_ids`` released ids
      (bounded, not a lifetime registry). An injected ``id_factory`` that returns such an id makes ``process()`` raise
      ``IncidentBuilderError`` with nothing changed: such a factory must never repeat an id, and beyond the remembered
      horizon only the factory guarantees it.
    * Uniqueness across restarts is outside A4a: it needs the durable store (A5); with the default ids it rests on the
      64 random bits.

Evidence (one match)
    * Process set: the root, every bound process, the parent chain from each bound process up to a process already
      in the set, then descendants of bound processes started within the context window. At most 50 nodes; the root
      and the bound processes are never dropped, the rest is kept in that order and the excess reported as
      ``PROCESS_SET_TRUNCATED``.
    * Evidence: every bound event (role ``matched``), then start/exit events of the root and bound processes, then
      start/exit events of the other included processes, then their file, network and DNS events inside the context
      window (all ``context``). At most 200; bound events are never dropped and the excess is reported as
      ``EVIDENCE_TRUNCATED``. Seeded placeholder starts (synthetic, never observed) are never evidence.
    * The context window is the rule's window (``window_seconds``, or ``threshold.window_seconds``) around the
      earliest and latest bound event.
    * Every evidence event's process is in ``process_nodes``; every relationship and connection cites at least one
      included event, and only included events (docs/07 section 2.8). A ``PARENT_OF`` edge needs an included event of
      the child that names that parent and cites the strongest one: the child's process start, else the earliest
      natively identified event, else the earliest one. It is ``observed`` only when the cited event is the child's
      process start (docs/02 section 2) with a native identity, neither the child nor the parent is a placeholder, the
      parent's identity is native, and no included event of the child names another parent or a parent PID other
      than the parent's; otherwise ``inferred`` with a note. A link resting on a non-start event, or disputed, also
      gets a ``PARENT_NOT_OBSERVED`` gap. A dispute is DEFINITIVE (a contradiction) only when a natively identified
      event of a child the graph saw starting names another parent instance or a different positive parent PID. An
      event whose identity attribution is uncertain (``pid_start_time``, ``unknown`` or any non-native resolution), or
      any event of a placeholder child, is disclosed in the note and a gap but disproves nothing. Missing identity metadata counts as native only for a process the graph saw
      starting, so the activity edges of a placeholder process are ``inferred`` too. A parent link that no included event names (it is known only to the process graph, for example from a
      seeded start) is omitted and reported as ``PARENT_NOT_OBSERVED``. The node's ``parent_process_instance_id`` keeps
      the graph's value either way.
    * ``CONNECTED_TO`` is created for outbound connections only (which side of an inbound connection is local is an
      open question, O1). Every included ``network_connect`` event gives one connection whose id is derived from the
      event id, so it is stable and unique; a connection whose addresses do not parse is omitted with a gap.
    * A match that cannot be represented (a binding without its event, a bound process missing from the graph, more
      bound events or protected processes than the contract allows) is never published partially: strict mode
      raises, non-strict mode counts it in ``matches_unrepresentable`` and logs an error. A body that fails contract
      validation (Pydantic or JSON Schema) is a builder defect and always raises ``IncidentBuilderError``, with the
      validation error as its ``__cause__``.
    * Capacity: ``IncidentLimits.max_incidents`` bounds the retained incidents. A detection that does not fit raises
      ``IncidentBuilderError`` in strict mode (nothing of that call is committed); non-strict mode drops it, counts
      ``matches_dropped_capacity`` and logs an error. There is no forced closing in A4a.
    * Startup check: every enabled rule's smallest faithful incident (its bound events, root and bound processes)
      must fit the contract. The engine already guarantees it (at most 5 steps, ``max_threshold_bindings <= 200``);
      the check makes a future change that breaks it fail at construction instead of at the first match.

Gaps and confidence
    * ``PARENT_NOT_OBSERVED`` for a root without a parent identity (whatever its parent PID, including 0) or with a
      placeholder or missing parent, for a missing or placeholder parent of a bound or path process, for unresolved
      ancestry reported by the sensor (endpoint-core README, "Unresolved ancestry"), and for every omitted
      ``PARENT_OF`` link, link resting on a non-start event, or disputed link. A reason whose parent is now
      established is an ``OTHER`` historical note.
    * ``IDENTITY_INFERRED`` for every included event whose identity was not resolved natively, every included
      placeholder process, and every included process whose start the graph saw with a non-native identity when that
      start event is not itself included (the graph keeps the value after the event leaves its cache). The stored value
      also makes the process's parent and activity edges ``inferred``. The Linux adapter does not produce such a start
      (exec events are native, procFS starts are placeholders); the Windows adapter is only specified.
    * ``FILE_READ_NOT_OBSERVABLE_ON_WINDOWS`` on Windows only when file evidence is included.
    * ``EVIDENCE_TRUNCATED`` also when the bound events of a threshold match cover fewer values than its
      ``distinct_count`` (the engine's ``max_threshold_bindings`` cut witnesses of counted values), compared with the
      engine's own canonicalization. Reaching the cap exactly, or a cut that only removed a second witness of an
      already witnessed value, is not reported; neither is anything the engine lost before counting (visible only in
      ``EngineStats``).
    * Parent provenance (integration concern, M3): only the child's process start supports an ``observed`` edge; a
      non-start event that names the parent supports an ``inferred`` one. An adapter that fills
      ``parent_process_instance_id`` from its own tables on events whose sensor record carries no parent (for example
      Sysmon events other than EID 1) would still make such inferred links look sensor-stated: adapters must leave it
      unset when the sensor did not report it.
    * Parent PID: only a positive ``ppid`` observes anything. 0 is the graph's own "unknown" marker and no source
      establishes that a sensor's 0 means "no parent"; a negative value is not a PID. Neither is a contradictory
      observation of the parent (a conflicting parent instance id or a different positive PID still is).
    * Confidence (agreed with the M7 owner; decided in this order):
      ``low`` when a lineage the rule REQUIRES (a sequence step with ``child_of`` or ``descendant_of``) cannot be
      established from the published ``PARENT_OF`` relationships: following them upward from the bound process of the
      step does not reach the process of its ``of`` step within the allowed generations, because a link is omitted or
      definitively contradicted by a natively identified event of the child (see above). The engine verified the lineage
      on its graph, so this is a valid detection the incident cannot prove, not an invalid one; the check needs only the published incident and the rule
      definition. An inferred but evidence-backed link does not break the chain. ``same`` lineages, single rules and
      threshold rules never give ``low``. AGREED (M7 owner): identity uncertainty in a ``same`` lineage or a threshold
      stays ``medium`` while the required condition is still verifiable (it weakens attribution); ``low`` is for a
      required condition that cannot be established. A disagreement about the parent from an event with an uncertain
      identity attribution is likewise ``medium``, never ``low`` by itself.
      ``medium`` when any process in the incident is a placeholder or any included event has a non-native identity
      (docs/07 section 2.8, anywhere in the incident), or when a missing, placeholder, omitted, contradicted or
      non-start-supported parent concerns the root, a bound process or a path between them (the root's OWN parent is
      outside that path and only adds a gap); otherwise ``high``. Truncation does not lower confidence by itself:
      what was observed is complete, and the gap says what is not shown. It can do so indirectly: when it removes the
      event that supported a link on the matched path, that link is omitted or inferred (and ``low`` if the rule
      requires it). A threshold match that binds fewer than ``min_distinct`` values cannot prove its threshold: it is
      refused as unrepresentable (an invalid detection), never published at a lower confidence.

Integration boundaries (for the caller: A5, A8)
    * Atomicity is the BUILDER's only. When ``process()`` runs, ``graph.apply`` and ``engine.evaluate`` have already
      committed their own state (deduplication, suppression, candidates). If ``process()`` raises, the engine will not
      report that detection again (the same event is a duplicate). It survives only if the caller still holds
      ``result`` and calls ``process()`` with it again, before the next ``apply`` or ``gc``, after removing the cause.
      For capacity that means acknowledging a closed version; an incident that is not yet due cannot be released, and
      a refused call does not advance the watermark. In strict mode a result mixing fresh and suppressed matches is
      refused as a whole, and retrying it is refused again.
    * Incident id protection is in memory and bounded (retained ids plus ``remembered_ids`` released ones). Durable
      uniqueness, across restarts or beyond that horizon, belongs to the store (A5).
    * ``EVIDENCE_TRUNCATED`` from a threshold match means counted values without a bound witness, nothing else. Other
      engine-side losses are visible only in ``EngineStats``; A4a does not report them in incidents.
    * Publishing is test-only. No A4a code stores or sends anything, tests acknowledge with test doubles, and no
      output may reach a real server before A5 provides the durable write that ``ack()`` stands for.
    * Serialization-safe admission. ``process()`` runs the publication path itself (``_validate`` then
      ``_canonical``) on every prepared incident and compares each evidence event, as published, with the observed
      ``HostEvent``. An incident that cannot be encoded (a lone surrogate such as ``"\\udcff"``, which
      ``HostEvent.model_validate`` accepts and the Linux adapter can pass through from a JSON escape) or that would be
      published differently from what was observed (NaN, infinity, sets, tuples, bytes, non-string keys in
      ``attributes``) is REJECTED, never repaired: strict mode raises ``IncidentBuilderError`` (chain:
      ``_Unserializable``, then the original error) with nothing changed; non-strict mode counts
      ``matches_unserializable``, logs an error and keeps the call's other matches. A rejected match takes no capacity.
    * A rejection is a builder-level decision, not the end of the detection's story: the engine has already consumed
      the event, and the raw telemetry is not kept by A4a. Recovering or quarantining malformed sensor data needs a
      policy agreed between the adapters, endpoint-core, the store (A5) and the agent loop (A8).
    * Partial flush failures. A build error that still happens at ``flush()`` (it should not, after admission) is
      isolated per incident. Non-strict ``flush()`` returns the other versions. Strict ``flush()`` raises
      ``IncidentFlushError`` whose ``pending`` holds exactly the versions the call would have returned. A caller (A5/A8)
      must then persist and ``ack()`` ``e.pending`` exactly as after a normal flush, record ``e.failed`` and
      ``e.__cause__``, and keep calling ``flush()``: the failed incidents are retried, and their versions keep their
      numbers. Nothing is acknowledged or discarded automatically. An incident that fails forever keeps its capacity
      slot; releasing it is a later policy (A4b/A5).

Time and determinism
    The builder reads no wall clock unless a ``clock`` is given (live mode), and randomness only in the default id
    factory. The watermark is the newest event time seen by ``process()`` (live: never later than the clock). An
    incident is due to close when the watermark reaches ``close_at + close_grace_seconds`` (``close_at`` is the match
    time plus the rule's ``incident_window_seconds``), or, live, when the clock reaches ``close_at +
    idle_close_seconds``.

Exceptions
    ``process()`` prepares everything first and commits with plain assignments, so an exception leaves the builder
    unchanged. Contract validation failures, while preparing or validating a document, raise ``IncidentBuilderError``
    with the original error as ``__cause__``. A document that cannot be published faithfully is a rejected match
    (above), also chained to the original error. ``flush()`` freezes incidents independently: one that fails to build
    is counted in ``build_errors`` and retried at the next flush; strict mode raises ``IncidentFlushError`` afterwards,
    chained to the first failure and carrying the available versions. ``MemoryError``, ``KeyboardInterrupt`` and
    ``SystemExit`` are never suppressed.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
import secrets
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Final, Literal

from nexus_contracts import HostConnection, HostEvent, Incident, validate_against_schema
from nexus_contracts import ProcessNode as ContractProcessNode
from nexus_contracts import Relationship
from pydantic import ValidationError

# The engine's own value canonicalization (IP fields as addresses, Windows strings case-folded): A4a must count a
# threshold match's witnessed values exactly as the engine counted distinct_count. Private to the package, read-only.
from .engine import (_UNUSABLE, EngineMatch, EngineResult, RuleEngine, _canonical_value, check_match_consistency,
                     events_agree)
from .graph import ProcessGraph, format_utc, parse_utc
from .graph import ProcessNode as GraphNode
from .rules import MAX_LINEAGE_DEPTH, Rule

log = logging.getLogger(__name__)

__all__ = ["BuilderStats", "IncidentBuilder", "IncidentBuilderError", "IncidentFlushError", "IncidentLimits",
           "PendingVersion", "MAX_EVIDENCE", "MAX_PROCESS_NODES"]

MAX_PROCESS_NODES: Final = 50          # incident.schema.json: process_nodes maxItems
MAX_EVIDENCE: Final = 200              # incident.schema.json: evidence maxItems
INCIDENT_ID: Final = re.compile(r"^[a-z0-9-]+:INC-[0-9A-Za-z-]+$")   # incident.schema.json: incident_id pattern
_PATH_LIMIT: Final = 2 * MAX_LINEAGE_DEPTH + 1                       # generations climbed from a bound process
_ALL_TYPES: Final = ("process_start", "process_exit", "file_access", "network_connect", "dns_query")
_LIFECYCLE: Final = ("process_start", "process_exit")
_NOT_ACCEPTED: Final = frozenset({"bad_identity", "foreign", "future"})   # events that never advance the watermark
_WARN_EVERY: Final = 1000


class IncidentBuilderError(ValueError):
    """The builder refused or could not complete an operation. After ``process()`` or ``ack()`` raises it, no incident
    state has changed (``ack()`` counts the rejection). ``flush()`` raises it only after processing every incident, so
    other incidents may have been frozen and counters updated."""


class IncidentFlushError(IncidentBuilderError):
    """Strict ``flush()``: some incidents could not be frozen. ``pending`` holds every version this call would have
    returned (frozen earlier or now, immutable, in creation order); ``failed`` the incident ids that could not be
    frozen; ``__cause__`` the first underlying error. Nothing was acknowledged or discarded: persist and ``ack`` the
    pending versions as after a normal flush; the failed incidents are retried by the next ``flush()``."""

    def __init__(self, message: str, *, pending: tuple[PendingVersion, ...], failed: tuple[str, ...]) -> None:
        super().__init__(message)
        self.pending = pending
        self.failed = failed


class _Unrepresentable(Exception):
    """A match cannot be represented within the contract; never published partially."""


class _Unserializable(_Unrepresentable):
    """A match whose incident cannot be published faithfully as canonical UTF-8 JSON."""


class _SchemaViolation(IncidentBuilderError):
    """A built document violates incident.schema.json; ``problems`` lists them as 'path: message'."""

    def __init__(self, message: str, problems: list[str]) -> None:
        super().__init__(message)
        self.problems = problems


_EVIDENCE_EVENT_PATH: Final = re.compile(r"^evidence/\d+/event(/|:)")   # a problem inside an observed HostEvent


@dataclass(frozen=True)
class IncidentLimits:
    """Bounds of the A4a builder. ``max_incidents`` counts every retained incident, open or waiting for the
    acknowledgement of its closed version. ``remembered_ids`` is how many released incident ids are still refused for
    a new incident (a bounded horizon, not a lifetime registry). The grace and idle values are provisional until
    measured in the lab."""

    max_incidents: int = 64
    remembered_ids: int = 4096
    close_grace_seconds: float = 5.0
    idle_close_seconds: float = 60.0

    def __post_init__(self) -> None:
        for name, low in (("max_incidents", 1), ("remembered_ids", 0)):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= 1_000_000:
                raise ValueError(f"invalid IncidentLimits: {name} must be an integer from {low} to 1000000, "
                                 f"got {value!r}")
        for name in ("close_grace_seconds", "idle_close_seconds"):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 86_400:
                raise ValueError(f"invalid IncidentLimits: {name} must be a number from 0 to 86400, got {value!r}")
        if self.idle_close_seconds < self.close_grace_seconds:
            raise ValueError("invalid IncidentLimits: idle_close_seconds cannot be below close_grace_seconds")


@dataclass(frozen=True)
class PendingVersion:
    """One immutable incident version: the exact bytes a store must record before ``ack``."""

    incident_id: str
    version: int
    status: Literal["open", "closed"]
    fingerprint: str                     # sha256 of the content without incident_version and updated_at_utc
    document: bytes                      # canonical UTF-8 JSON of the Incident (sorted keys, no whitespace)

    def to_dict(self) -> dict[str, Any]:
        return json.loads(self.document)

    def to_incident(self) -> Incident:
        return Incident.model_validate_json(self.document)


@dataclass(frozen=True)
class BuilderStats:
    """Counters since construction. In non-strict mode every detection or evidence that A4a drops or does not support
    is counted here; strict mode raises instead of counting the refused call."""

    incidents_created: int = 0
    incidents_released: int = 0          # closed version acknowledged: state released
    versions_frozen: int = 0
    versions_acked: int = 0
    acks_duplicate: int = 0
    acks_rejected: int = 0
    build_errors: int = 0                # flush could not build or validate a version (retried next flush)
    matches_unrepresentable: int = 0     # non-strict: a match that could not be represented (never published)
    matches_unserializable: int = 0      # non-strict: a match whose incident could not be published faithfully
    matches_dropped_capacity: int = 0    # non-strict: a match arrived while max_incidents incidents were retained
    repeats_unsupported: int = 0         # non-strict: SuppressedMatch evidence not handled (A4b)
    evidence_truncated: int = 0          # incidents whose context evidence hit the 200 cap
    nodes_truncated: int = 0             # incidents whose process set hit the 50 cap
    connections_omitted: int = 0         # network events whose addresses do not parse
    threshold_values_unwitnessed: int = 0   # threshold matches where a counted value has no bound witness
    ids_redrawn: int = 0                 # default ids drawn again because the first draw was in use


@dataclass(eq=False)
class _State:
    incident_id: str
    body: Mapping[str, Any]              # everything except incident_version, status and updated_at_utc
    detected_at: datetime
    close_at: datetime
    closing: bool = False
    dirty: bool = True                   # content changed since the last frozen version
    pending: PendingVersion | None = None
    acked_version: int = 0
    acked_fingerprint: str | None = None
    acked_identity: tuple | None = None  # (status, fingerprint, sha256 of the bytes): recognises a duplicate ack
    last_updated_at: datetime | None = None
    snapshot: _Snapshot | None = None    # A4b-A: what a later rebuild needs, detached from the graph (not used by A4a)


def _identity(pending: PendingVersion) -> tuple:
    return (pending.incident_id, pending.version, pending.status, pending.fingerprint,
            hashlib.sha256(pending.document).digest())


@dataclass
class _Draft:
    """A prepared incident, before an id is assigned."""

    match: EngineMatch
    body: dict[str, Any]
    detected_at: datetime
    close_at: datetime
    truncated_evidence: bool
    truncated_nodes: bool
    omitted_connections: int
    unwitnessed: bool
    snapshot: _Snapshot


@dataclass(frozen=True, eq=False)
class _Snapshot:
    """Everything the build of an incident needs from the process graph, detached from it (A4b-A foundation).

    Nothing here aliases the graph or an object the caller owns: nodes are reduced copies (their event-id lists and
    children are emptied, so a long-lived process cannot make the snapshot large), events are deep copies, and the
    match is rebuilt over those copies. Later graph updates, ``gc``, placeholder resolution or mutation of the
    caller's events cannot change it. It is read-only by convention (the dataclass is frozen, the mappings are
    read-only views, the copied events and nodes are private to the builder).

    Bounds: at most ``MAX_PROCESS_NODES`` nodes in ``nodes`` and ``MAX_PROCESS_NODES`` in ``parents`` (one lookup per
    process on the matched path), ``MAX_EVIDENCE`` events in ``chosen``, one match in A4b-A (the build interface takes a
    sequence, merging is not enabled). ``dropped_nodes`` and ``dropped_events`` are counts, not objects."""

    matches: tuple[EngineMatch, ...]           # isolated copies: events are the copies in ``chosen``
    order: tuple[str, ...]                     # published process order, at most MAX_PROCESS_NODES
    bound_pids: tuple[str, ...]
    protected: frozenset[str]                  # root and bound processes: never dropped
    path: frozenset[str]                       # root, bound processes and the chains between them (within ``order``)
    nodes: Mapping[str, GraphNode]             # reduced copies of the processes in ``order``
    parents: Mapping[str, GraphNode | None]    # the graph's answer for the parent of each process on the path (None: absent)
    chosen: tuple[HostEvent, ...]              # evidence events in published order (deep copies), at most MAX_EVIDENCE
    matched_ids: frozenset[str]
    dropped_nodes: int
    dropped_events: int


@dataclass(frozen=True)
class _Released:
    """What is remembered of a released incident (bounded by ``IncidentLimits.remembered_ids``): enough to find the
    predecessor of a later incident of the same root in A4b. A4b-A only records it."""

    root_process_instance_id: str
    close_at: datetime
    last_version: int


@dataclass
class _Gaps:
    items: list[dict[str, Any]] = field(default_factory=list)
    lowers_confidence: bool = False
    _seen: set[tuple] = field(default_factory=set)

    def add(self, code: str, message: str, related: Iterable[str] = (), on_path: bool = False) -> None:
        related = list(dict.fromkeys(related))
        key = (code, message, tuple(related))
        if key not in self._seen:
            self._seen.add(key)
            self.items.append({"code": code, "message": message, "related": related})
        self.lowers_confidence |= on_path


def _reduced(node: GraphNode) -> GraphNode:
    """A private copy of a graph node for a snapshot: every field the build reads, none of the lists that grow with a
    process's activity (cached event ids, children, rule hits), which stay empty."""
    return replace(node, children=set(), file_events=[], network_events=[], dns_events=[], rule_hits=[])


def _first_error(exc: ValidationError) -> str:
    first = exc.errors()[0]
    return f"{exc.error_count()} error(s), first: {first['loc']}: {first['msg']}"


def _canonical(data: Any) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _is_seeded_start(event: HostEvent) -> bool:
    attributes = event.attributes
    return event.event_type == "process_start" and (
        attributes.get("placeholder") is True or attributes.get("identity_resolution") == "placeholder")


def _inferred_resolution(event: HostEvent) -> str | None:
    """The identity resolution when it is not native (same test as the engine's ``identity_inferred_event_ids``)."""
    resolution = event.attributes.get("identity_resolution")
    return resolution if isinstance(resolution, str) and resolution != "native" else None


def _stored_resolution(node: GraphNode) -> str | None:
    """The identity resolution the graph recorded when it saw the process start, when it was not native. It outlives
    the start event, which can leave the graph's cache and the incident. A placeholder is reported separately."""
    resolution = node.identity_resolution
    return resolution if isinstance(resolution, str) and resolution != "native" and not node.placeholder else None


def _connection_id(event_id: str) -> str:
    try:
        return "conn-" + hashlib.sha256(event_id.encode("utf-8")).hexdigest()[:20]
    except UnicodeEncodeError as exc:
        raise _Unserializable(f"event id {event_id!r} is not valid Unicode text") from exc


def _rule_window(rule: Rule) -> timedelta:
    seconds = rule.threshold.window_seconds if rule.kind == "threshold" else rule.window_seconds
    return timedelta(seconds=seconds)


class IncidentBuilder:
    """Phase A4a incident builder: one incident per fresh ``EngineMatch``, published through frozen versions.

    Calling contract (single-threaded, one builder per engine and graph)::

        graph.apply(event)
        result = engine.evaluate(graph, event)
        builder.process(graph, event, result)    # immediately, before the next apply or gc
        ...
        for pending in builder.flush():           # e.g. once a second
            store.commit(pending)                 # A5: durable write of pending.document
            builder.ack(pending)                  # only after the durable write succeeded
    """

    def __init__(self, engine: RuleEngine, *, os: Literal["linux", "windows"], limits: IncidentLimits | None = None,
                 id_factory: Callable[[datetime], str] | None = None, clock: Callable[[], datetime] | None = None,
                 agent_version: str | None = None, strict: bool = True) -> None:
        if not isinstance(engine, RuleEngine):
            raise TypeError("engine must be a RuleEngine")
        if engine.endpoint_id is None:
            raise ValueError("the engine must be constructed with endpoint_id=: incident ids carry it")
        if os not in ("linux", "windows"):
            raise ValueError(f"os must be 'linux' or 'windows', got {os!r}")
        if limits is not None and not isinstance(limits, IncidentLimits):
            raise TypeError("limits must be an IncidentLimits")
        if id_factory is not None and not callable(id_factory):
            raise TypeError("id_factory must be callable")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable")
        if agent_version is not None and not isinstance(agent_version, str):
            raise TypeError("agent_version must be a string")
        self.endpoint_id: Final[str] = engine.endpoint_id
        self.os: Final = os
        self.limits: Final = limits or IncidentLimits()
        self.strict: Final = bool(strict)
        self._engine_binding_cap: Final = engine.limits.max_threshold_bindings
        self._id_factory = id_factory
        self._clock = clock
        self._agent_version = agent_version
        self._check_capacity(engine.enabled_rules)
        self._incidents: dict[str, _State] = {}     # insertion order = creation order
        self._released: OrderedDict[str, _Released] = OrderedDict()   # the last ``remembered_ids`` released ids
        self._newest: datetime | None = None
        self._counters = {f.name: 0 for f in fields(BuilderStats)}

    # ------------------------------------------------------------------ queries
    def stats(self) -> BuilderStats:
        return BuilderStats(**self._counters)

    def state_sizes(self) -> Mapping[str, int]:
        pending = sum(1 for state in self._incidents.values() if state.pending is not None)
        return MappingProxyType({"incidents": len(self._incidents), "pending_versions": pending})

    def state_bounds(self) -> Mapping[str, int]:
        return MappingProxyType({"incidents": self.limits.max_incidents, "pending_versions": self.limits.max_incidents})

    def retained_sizes(self) -> Mapping[str, int]:
        """What the retained snapshots and tombstones hold right now (A4b-A). Separate from ``state_sizes`` so that
        method keeps returning exactly what A4a documented."""
        snaps = [state.snapshot for state in self._incidents.values() if state.snapshot is not None]
        return MappingProxyType({"snapshots": len(snaps), "nodes": sum(len(s.nodes) for s in snaps),
                                 "parent_lookups": sum(len(s.parents) for s in snaps),
                                 "events": sum(len(s.chosen) for s in snaps),
                                 "matches": sum(len(s.matches) for s in snaps), "tombstones": len(self._released)})

    def retained_bounds(self) -> Mapping[str, int]:
        """The most ``retained_sizes`` can reach with these limits (every retained incident at its contract maximum)."""
        n = self.limits.max_incidents
        return MappingProxyType({"snapshots": n, "nodes": n * MAX_PROCESS_NODES, "parent_lookups": n * MAX_PROCESS_NODES,
                                 "events": n * MAX_EVIDENCE, "matches": n, "tombstones": self.limits.remembered_ids})

    def incident_ids(self) -> tuple[str, ...]:
        return tuple(self._incidents)

    # ------------------------------------------------------------------ input
    def process(self, graph: ProcessGraph, event: HostEvent, result: EngineResult) -> None:
        """Turn the fresh matches of one ``evaluate`` result into new incidents. Call it right after ``evaluate``.

        All-or-nothing: an exception (strict refusal, invalid input, a failed build) leaves the builder unchanged."""
        if not isinstance(graph, ProcessGraph) or not isinstance(event, HostEvent) or not isinstance(result, EngineResult):
            raise TypeError("process(graph, event, result) needs a ProcessGraph, a HostEvent and an EngineResult")
        if result.suppressed and self.strict:
            raise IncidentBuilderError(
                f"{len(result.suppressed)} suppressed match(es) received: A4a does not add repeat evidence to incidents "
                "(A4b); this builder must not be used as a live pipeline")
        moment = parse_utc(event.timestamp_utc) if result.disposition not in _NOT_ACCEPTED else None

        drafts: list[_Draft] = []
        unrepresentable = unserializable = 0
        for match in result.matches:
            try:
                drafts.append(self._prepare(graph, match))
            except ValidationError as exc:       # a contract sub-model (node, relationship, connection) refused its data
                raise IncidentBuilderError(f"incident for {match.rule.id} violates the contract models: "
                                           f"{_first_error(exc)}") from exc
            except _Unrepresentable as exc:
                serial = isinstance(exc, _Unserializable)
                if self.strict:
                    what = "cannot be published faithfully" if serial else "cannot be represented"
                    raise IncidentBuilderError(f"match of {match.rule.id} {what}: {exc}") from exc
                counter = "matches_unserializable" if serial else "matches_unrepresentable"
                if serial:
                    unserializable += 1
                else:
                    unrepresentable += 1
                self._log(logging.ERROR, counter,
                          "match of %s (root %s, trigger %s) is rejected and not published: %s",
                          match.rule.id, match.root_process_instance_id, match.trigger_event_id, exc)
        room = max(0, self.limits.max_incidents - len(self._incidents))
        accepted, dropped = drafts[:room], drafts[room:]
        if dropped and self.strict:
            raise IncidentBuilderError(
                f"{len(dropped)} detection(s) refused: {len(self._incidents)} incidents are retained "
                f"(max_incidents={self.limits.max_incidents}); acknowledge closed versions to release them")
        taken = set(self._incidents)
        states = []
        redrawn = 0
        for draft in accepted:
            incident_id, draws = self._new_id(draft.detected_at, taken)
            redrawn += draws
            taken.add(incident_id)
            # the body passed the serialization preflight in _prepare; the id is ASCII by its pattern and changes nothing
            body = {**draft.body, "incident_id": incident_id}
            states.append(_State(incident_id, MappingProxyType(body), draft.detected_at, draft.close_at,
                                 snapshot=draft.snapshot))

        # commit: plain assignments only
        for state, draft in zip(states, accepted):
            self._incidents[state.incident_id] = state
            self._counters["incidents_created"] += 1
            self._counters["evidence_truncated"] += draft.truncated_evidence
            self._counters["nodes_truncated"] += draft.truncated_nodes
            self._counters["connections_omitted"] += draft.omitted_connections
            self._counters["threshold_values_unwitnessed"] += draft.unwitnessed
        self._counters["ids_redrawn"] += redrawn
        self._counters["matches_unrepresentable"] += unrepresentable
        self._counters["matches_unserializable"] += unserializable
        self._counters["matches_dropped_capacity"] += len(dropped)
        self._counters["repeats_unsupported"] += len(result.suppressed)
        if moment is not None:
            self._newest = moment if self._newest is None else max(self._newest, moment)

        for draft in dropped:
            self._log(logging.ERROR, "matches_dropped_capacity",
                      "match of %s (root %s) dropped: %d incidents retained (max_incidents); acknowledge closed versions",
                      draft.match.rule.id, draft.match.root_process_instance_id, len(self._incidents))
        if result.suppressed:
            self._log(logging.WARNING, "repeats_unsupported",
                      "%d suppressed match(es) ignored: repeat evidence is not added in A4a", len(result.suppressed))

    # ------------------------------------------------------------------ publishing
    def flush(self) -> tuple[PendingVersion, ...]:
        """The pending version of every incident that has one or needs one, in creation order.

        An existing pending version is returned unchanged. A new one is frozen only when the content changed since
        the last acknowledged version. An incident that fails to build is skipped (``build_errors``) and retried at
        the next flush. In strict mode ``IncidentFlushError`` is then raised after every incident was processed: its
        ``pending`` holds exactly what this call would have returned, ``failed`` the failed incident ids, and
        ``__cause__`` the first failure. Non-strict mode returns the available versions and only counts the failures.
        Either way one failing incident never hides the others' versions."""
        watermark = self._watermark()
        now = self._clock() if self._clock is not None else None
        out: list[PendingVersion] = []
        failures: list[tuple[str, Exception]] = []
        for state in list(self._incidents.values()):
            if not state.closing and self._due(state, watermark, now):
                state.closing = True                       # sticky: a later version is always closed
                state.dirty = True
            if state.pending is not None:
                out.append(state.pending)                  # frozen: never rebuilt
                continue
            if not state.dirty:
                continue
            try:
                pending = self._freeze(state, watermark)
            except MemoryError:
                raise
            except Exception as exc:  # noqa: BLE001 - isolate one incident; counted and retried
                failures.append((state.incident_id, exc))
                self._counters["build_errors"] += 1
                self._log(logging.ERROR, "build_errors", "incident %s could not be frozen: %r", state.incident_id, exc)
                continue
            state.dirty = False
            if pending is None:                            # content equals the acknowledged version
                continue
            state.pending = pending
            self._counters["versions_frozen"] += 1
            out.append(pending)
        if failures and self.strict:
            first_id, first = failures[0]
            raise IncidentFlushError(
                f"{len(failures)} incident(s) could not be frozen: {', '.join(i for i, _ in failures)}; "
                f"first failure ({first_id}): {type(first).__name__}: {first}; {len(out)} pending version(s) are "
                "available in .pending", pending=tuple(out), failed=tuple(i for i, _ in failures)) from first
        return tuple(out)

    def ack(self, pending: PendingVersion) -> None:
        """Confirm that ``pending`` (exactly these bytes) is durably recorded. Only the current pending version is
        accepted; acknowledging the last acknowledged version again is a no-op; anything else raises and changes
        nothing."""
        if not isinstance(pending, PendingVersion):
            raise TypeError("ack() needs a PendingVersion")
        state = self._incidents.get(pending.incident_id)
        if state is None:
            self._counters["acks_rejected"] += 1
            raise IncidentBuilderError(f"unknown or already released incident {pending.incident_id!r}")
        if state.pending is not None and pending == state.pending:
            state.acked_version, state.acked_fingerprint = pending.version, pending.fingerprint
            state.acked_identity, state.pending = _identity(pending), None
            self._counters["versions_acked"] += 1
            if pending.status == "closed" and not state.dirty:
                del self._incidents[pending.incident_id]
                if self.limits.remembered_ids:
                    self._released[pending.incident_id] = _Released(
                        state.body["root_process_instance_id"], state.close_at, pending.version)
                    while len(self._released) > self.limits.remembered_ids:
                        self._released.popitem(last=False)
                self._counters["incidents_released"] += 1
            return
        if state.acked_identity is not None and _identity(pending) == state.acked_identity:
            self._counters["acks_duplicate"] += 1
            return
        self._counters["acks_rejected"] += 1
        current = f"v{state.pending.version}" if state.pending is not None else "none"
        raise IncidentBuilderError(f"ack of {pending.incident_id} v{pending.version} rejected: it is not the current "
                                   f"pending version (pending: {current})")

    # ------------------------------------------------------------------ internals: lifecycle
    def _watermark(self) -> datetime | None:
        if self._newest is None:
            return None
        if self._clock is None:
            return self._newest
        return min(self._newest, self._clock())

    def _due(self, state: _State, watermark: datetime | None, now: datetime | None) -> bool:
        if watermark is not None and watermark >= state.close_at + timedelta(seconds=self.limits.close_grace_seconds):
            return True
        return now is not None and now >= state.close_at + timedelta(seconds=self.limits.idle_close_seconds)

    def _freeze(self, state: _State, watermark: datetime | None) -> PendingVersion | None:
        status = "closed" if state.closing else "open"
        candidates = [state.detected_at, *(t for t in (state.last_updated_at, watermark) if t is not None)]
        updated_at = max(candidates)
        version = state.acked_version + 1
        document = self._validate(state.body, version=version, status=status, updated_at=updated_at)
        content = {k: v for k, v in document.items() if k not in ("incident_version", "updated_at_utc")}
        fingerprint = hashlib.sha256(_canonical(content)).hexdigest()
        if fingerprint == state.acked_fingerprint:
            return None                                    # nothing changed since the acknowledged version
        state.last_updated_at = updated_at
        return PendingVersion(state.incident_id, version, status, fingerprint, _canonical(document))

    def _validate(self, body: Mapping[str, Any], *, version: int, status: str, updated_at: datetime) -> dict[str, Any]:
        """The full document, validated by the Pydantic model and the JSON Schema; raises on any problem."""
        document = {**body, "incident_version": version, "status": status, "updated_at_utc": format_utc(updated_at)}
        try:
            data = Incident.model_validate(document).model_dump(mode="json", by_alias=True, exclude_none=True)
        except ValidationError as exc:
            raise IncidentBuilderError(f"built incident violates the Incident model: {_first_error(exc)}") from exc
        problems = validate_against_schema("incident", data)
        if problems:
            raise _SchemaViolation("built incident violates incident.schema.json: " + "; ".join(problems[:5]), problems)
        return data

    def _new_id(self, detected_at: datetime, taken: set[str]) -> tuple[str, int]:
        """An id not retained, not drawn in this call and not among the last ``remembered_ids`` released ones, and the
        number of extra draws. The default carries 64 random bits; an injected factory that repeats an id is refused
        (it would put a second document under an existing (id, version))."""
        for draw in range(8):
            if self._id_factory is not None:
                incident_id = self._id_factory(detected_at)
            else:
                incident_id = f"{self.endpoint_id}:INC-{detected_at:%Y%m%dT%H%M%S}-{secrets.token_hex(8)}"
            if not isinstance(incident_id, str) or not INCIDENT_ID.fullmatch(incident_id) \
                    or not incident_id.startswith(f"{self.endpoint_id}:"):
                raise IncidentBuilderError(f"id_factory returned an invalid incident id {incident_id!r}")
            if incident_id not in taken and incident_id not in self._released:
                return incident_id, draw
            if self._id_factory is not None:
                raise IncidentBuilderError(f"id_factory returned {incident_id!r}, which is in use or was released "
                                           "recently: an incident id must never be reused")
        raise IncidentBuilderError("could not draw an unused incident id")

    def _check_capacity(self, rules: Iterable[Rule]) -> None:
        """Every enabled rule's smallest faithful incident (its bound events, its root and bound processes) must fit."""
        for rule in rules:
            if rule.kind == "threshold":
                events, processes = self._engine_binding_cap, 2
            else:
                events, processes = len(rule.steps), len(rule.steps) + 1
            if events > MAX_EVIDENCE or processes > MAX_PROCESS_NODES:
                raise IncidentBuilderError(f"{rule.id}: one match can bind {events} events in {processes} processes, "
                                           f"more than an incident holds ({MAX_EVIDENCE} / {MAX_PROCESS_NODES})")

    def _log(self, level: int, counter: str, message: str, *args: object) -> None:
        count = self._counters.get(counter, 1)
        if count <= 1 or count % _WARN_EVERY == 0:
            try:
                log.log(level, message, *args)
            except MemoryError:
                raise
            except Exception:  # noqa: BLE001 - a broken log sink must not break the builder
                pass

    # ------------------------------------------------------------------ internals: one match
    def _prepare(self, graph: ProcessGraph, match: EngineMatch) -> _Draft:
        """One match -> a prepared incident: collect what the graph knows, build the body from that, check admission.

        The two steps are separate so that a later build (A4b) needs no graph: ``_collect`` is the only code that reads
        the graph and the caller's objects, ``_build`` only reads the snapshot."""
        snapshot, observed = self._collect(graph, match)
        draft = self._build(snapshot)
        self._preflight(draft.body, observed, match.matched_at)
        return draft

    def _collect(self, graph: ProcessGraph, match: EngineMatch) -> tuple[_Snapshot, list[HostEvent]]:
        """Everything the build needs from the graph and from ``match``, copied (see ``_Snapshot``). Also returns the
        observed (original) evidence events, aligned with ``snapshot.chosen``, for the faithfulness check; they are
        not retained."""
        rule = match.rule
        bound = self._bound_events(match, validate=True)
        if len(bound) > MAX_EVIDENCE:
            raise _Unrepresentable(f"{len(bound)} bound events exceed the incident's {MAX_EVIDENCE}")
        matched_ids = {e.event_id for e in bound}
        try:
            check_match_consistency(match)
        except ValueError as exc:
            raise _Unrepresentable(str(exc)) from exc

        root_id = match.root_process_instance_id
        bound_pids = list(dict.fromkeys(e.process_instance_id for e in bound))
        protected = list(dict.fromkeys([root_id, *bound_pids]))
        if len(protected) > MAX_PROCESS_NODES:
            raise _Unrepresentable(f"{len(protected)} root and bound processes exceed the incident's {MAX_PROCESS_NODES}")
        nodes: dict[str, GraphNode] = {}
        for pid in protected:
            node = graph.get(pid)
            if node is None:
                raise _Unrepresentable(f"process {pid} is not in the graph: process() must follow evaluate() at once")
            nodes[pid] = node
        self._check_graph_facts(graph, match, nodes, bound_pids)

        times = [parse_utc(e.timestamp_utc) for e in bound]
        window = _rule_window(rule)
        low, high = min(times) - window, max(times) + window

        # process set: root, bound, parent chains up to the set, descendants in the window
        order = list(protected)
        for pid in bound_pids:
            for node in self._chain(graph, pid, set(order)):
                nodes[node.process_instance_id] = node
                order.append(node.process_instance_id)
        path_set = set(order)                      # root, bound processes and the chains between them
        depth = rule.context.max_descendant_depth
        if depth:
            for pid in bound_pids:
                for kid in graph.descendants(pid, max_depth=depth, since=low):
                    if kid.sort_time <= high and kid.process_instance_id not in nodes:
                        nodes[kid.process_instance_id] = kid
                        order.append(kid.process_instance_id)
        dropped_nodes = max(0, len(order) - MAX_PROCESS_NODES)
        order = order[:MAX_PROCESS_NODES]
        protected_set = set(protected)
        path_set &= set(order)

        # evidence selection (pure over the cached events)
        cached = graph.events_for(order, _ALL_TYPES)
        rank = {e.event_id: i for i, e in enumerate(cached)}
        for i, event in enumerate(bound):
            rank.setdefault(event.event_id, len(cached) + i)
        lifecycle_core, lifecycle_rest, activity = [], [], []
        bound_by_id = {e.event_id: e for e in bound}
        for event in cached:
            if event.event_id in matched_ids:
                if not events_agree(bound_by_id[event.event_id], event):
                    self._check_publishable(bound_by_id[event.event_id])    # an unpublishable bound event keeps its own reason
                    raise _Unrepresentable(f"event {event.event_id} in the graph differs from the event the match bound; "
                                           "one event id is one event")
                continue
            if _is_seeded_start(event):
                continue
            if event.event_type in _LIFECYCLE:
                (lifecycle_core if event.process_instance_id in protected_set else lifecycle_rest).append(event)
            elif low <= parse_utc(event.timestamp_utc) <= high:
                activity.append(event)
        context = [*lifecycle_core, *lifecycle_rest, *activity]
        room = MAX_EVIDENCE - len(bound)
        dropped_events = max(0, len(context) - room)
        chosen = bound + context[:room]
        chosen.sort(key=lambda e: (parse_utc(e.timestamp_utc), rank[e.event_id]))

        # what the lineage and ancestry checks read about the parent of each process on the path
        parent_lookups: dict[str, GraphNode | None] = {}
        for pid in order:
            parent_id = nodes[pid].parent_process_instance_id
            if pid in path_set and parent_id is not None and parent_id not in parent_lookups:
                parent_lookups[parent_id] = graph.get(parent_id)

        # isolate: nothing below aliases the graph, the cache, or the caller's match and events
        try:
            copies = {e.event_id: e.model_copy(deep=True) for e in chosen}
        except MemoryError:
            raise
        except Exception as exc:  # noqa: BLE001 - an event that cannot be copied cannot be retained faithfully
            raise _Unserializable(f"an evidence event cannot be copied: {type(exc).__name__}: {exc!r}") from exc
        isolated = replace(match, bindings=dict(match.bindings), process_by_step=dict(match.process_by_step),
                           events={step: copies[event.event_id] for step, event in match.events.items()})
        snapshot = _Snapshot(
            matches=(isolated,), order=tuple(order), bound_pids=tuple(bound_pids), protected=frozenset(protected),
            path=frozenset(path_set),
            nodes=MappingProxyType({pid: _reduced(nodes[pid]) for pid in order}),
            parents=MappingProxyType({pid: None if node is None else _reduced(node) for pid, node in parent_lookups.items()}),
            chosen=tuple(copies[e.event_id] for e in chosen), matched_ids=frozenset(matched_ids),
            dropped_nodes=dropped_nodes, dropped_events=dropped_events)
        return snapshot, chosen

    def _build(self, snap: _Snapshot) -> _Draft:
        """The incident body from a snapshot alone (no graph, no caller objects). A4b-A builds exactly one match;
        the interface takes a sequence so that merging can use it, and refuses more than one until then."""
        if len(snap.matches) != 1:
            raise IncidentBuilderError("merging several matches into one incident is not available yet (A4b)")
        match = snap.matches[0]
        rule = match.rule
        bound = self._bound_events(match)
        matched_ids = snap.matched_ids
        root_id = match.root_process_instance_id
        bound_pids = list(snap.bound_pids)
        order = list(snap.order)
        nodes = snap.nodes
        path_set = set(snap.path)
        chosen = list(snap.chosen)
        dropped_nodes, dropped_events = snap.dropped_nodes, snap.dropped_events

        try:
            evidence = [{"event_id": e.event_id, "role": "matched" if e.event_id in matched_ids else "context",
                         "event": e.model_dump(mode="json", exclude_none=True)} for e in chosen]
        except ValueError as exc:       # UnicodeError and PydanticSerializationError are ValueErrors
            raise _Unserializable(f"an evidence event cannot be serialized: {type(exc).__name__}: {exc!r}") from exc
        by_process: dict[str, list[HostEvent]] = {}
        for event in chosen:
            by_process.setdefault(event.process_instance_id, []).append(event)

        gaps = _Gaps()
        connections, omitted = self._connections(chosen, gaps)
        self._ancestry_gaps(snap.parents, match, order, nodes, path_set, bound, gaps)
        relationships, contradicted = self._relationships(order, nodes, chosen, by_process, path_set, gaps)
        lineage_unestablished = self._required_lineage(match, relationships, contradicted, gaps)
        # A placeholder or fallback identity anywhere in the incident caps confidence at medium (docs/07 section 2.8,
        # docs/02 section 1), not only on the matched path.
        for event in chosen:
            resolution = _inferred_resolution(event)
            if resolution is not None:
                gaps.add("IDENTITY_INFERRED",
                         f"the process of event {event.event_id} was identified by {resolution!r}, not natively",
                         [event.event_id, event.process_instance_id], on_path=True)
        for pid in order:
            if nodes[pid].placeholder:
                gaps.add("IDENTITY_INFERRED", f"process {pid} is a placeholder: its start was not observed", [pid],
                         on_path=True)
            elif (stored := _stored_resolution(nodes[pid])) is not None and not any(
                    _inferred_resolution(e) is not None for e in by_process.get(pid, [])):
                # The event that carried the doubt is not included (evicted, or never needed as evidence); the graph
                # still knows it, so the incident must not look cleaner than what was observed.
                gaps.add("IDENTITY_INFERRED", f"process {pid} was identified by {stored!r}, not natively (recorded "
                         "when its start was observed; that event is not included)", [pid], on_path=True)
        file_events = [e.event_id for e in chosen if e.event_type == "file_access"]
        if self.os == "windows" and file_events:
            gaps.add("FILE_READ_NOT_OBSERVABLE_ON_WINDOWS",
                     "file reads are not observable on Windows with the NEXUS Sysmon profiles; only file creation and "
                     "deletion are reported", file_events)
        if dropped_nodes:
            gaps.add("PROCESS_SET_TRUNCATED",
                     f"{dropped_nodes} related process(es) not included: an incident holds {MAX_PROCESS_NODES}")
        if dropped_events:
            gaps.add("EVIDENCE_TRUNCATED",
                     f"{dropped_events} context event(s) not included: an incident holds {MAX_EVIDENCE} events")
        unwitnessed = self._unwitnessed_values(match, bound)
        if unwitnessed and match.distinct_count - unwitnessed < rule.threshold.min_distinct:
            # Truncation may cut witnesses of counted values, but the engine's startup check keeps at least
            # min_distinct of them. Fewer cannot prove the threshold: an invalid detection, never a low-confidence one.
            raise _Unrepresentable(f"bound events cover {match.distinct_count - unwitnessed} values of "
                                   f"{rule.threshold.distinct_field}, fewer than min_distinct={rule.threshold.min_distinct}: "
                                   "the threshold is not established")
        if unwitnessed:
            gaps.add("EVIDENCE_TRUNCATED",
                     f"{unwitnessed} of the {match.distinct_count} counted values of {rule.threshold.distinct_field} have "
                     f"no witness here: the engine bound {len(bound)} events (max_threshold_bindings="
                     f"{self._engine_binding_cap})", [rule.id])

        body: dict[str, Any] = {
            "schema_version": "1.0",
            "endpoint_id": self.endpoint_id,
            "os": self.os,
            "detected_at_utc": format_utc(match.matched_at),
            "severity": rule.severity,
            "confidence": "low" if lineage_unestablished else "medium" if gaps.lowers_confidence else "high",
            "title": rule.title[:200],
            "rule_matches": [match.to_contract().model_dump(mode="json", exclude_none=True)],
            "technique_ids": list(dict.fromkeys(rule.technique_ids)),
            "root_process_instance_id": root_id,
            "process_nodes": [self._node(nodes[pid], "root" if pid == root_id else
                                         "matched" if pid in bound_pids else "context") for pid in order],
            "relationships": relationships,
            "evidence": evidence,
            "connections": connections,
            "gaps": gaps.items,
            "local_response": self._local_response(match),
            "related_incident_ids": [],
        }
        if self._agent_version is not None:
            body["agent_version"] = self._agent_version
        close_at = match.matched_at + timedelta(seconds=rule.context.incident_window_seconds)
        return _Draft(match, body, match.matched_at, close_at, bool(dropped_events), bool(dropped_nodes), omitted,
                      bool(unwitnessed), snap)

    @staticmethod
    def _check_publishable(event: HostEvent) -> None:
        """Raise ``_Unserializable`` unless ``event`` survives the publication path exactly (see ``_preflight``)."""
        dumped = event.model_dump(mode="python", exclude_none=True)
        try:
            same = json.loads(_canonical(dumped)) == dumped
        except (TypeError, ValueError) as exc:
            raise _Unserializable(f"event {event.event_id!r} cannot be published: {type(exc).__name__}: {exc!r}") from exc
        if not same:
            raise _Unserializable(f"event {event.event_id!r} would not be published as observed")

    @staticmethod
    def _check_graph_facts(graph: ProcessGraph, match: EngineMatch, nodes: Mapping[str, GraphNode],
                           bound_pids: list[str]) -> None:
        """The facts of ``match`` that only the graph can confirm, checked against the graph the engine just read
        (process() must follow evaluate() at once): which processes are placeholders, and the root's parent flags.
        What this cannot establish (that the root is a true ancestor, that a lineage or window held) stays the engine's."""
        listed = set(match.placeholder_process_ids)
        for pid in bound_pids:
            if nodes[pid].placeholder and pid not in listed:
                raise _Unrepresentable(f"bound process {pid} is a placeholder in the graph but the match does not list it")
        for pid in match.placeholder_process_ids:
            node = graph.get(pid)
            if node is None or not node.placeholder:
                raise _Unrepresentable(f"the match lists {pid} as a placeholder but the graph says otherwise")
        root = nodes[match.root_process_instance_id]
        parent = graph.get(root.parent_process_instance_id) if root.parent_process_instance_id is not None else None
        missing = root.parent_process_instance_id is not None and parent is None
        placeholder = parent is not None and parent.placeholder
        if match.root_parent_missing != missing or match.root_parent_is_placeholder != placeholder:
            raise _Unrepresentable("the match's root parent flags contradict the graph")

    def _bound_events(self, match: EngineMatch, validate: bool = False) -> list[HostEvent]:
        """The distinct bound events of ``match`` in binding order. ``validate`` checks the match against this builder
        (every binding has its event, the event belongs to this endpoint and OS)."""
        bound: list[HostEvent] = []
        seen: set[str] = set()
        for step, event_id in match.bindings.items():
            event = match.events.get(step)
            if validate:
                if event is None or event.event_id != event_id:
                    raise _Unrepresentable(f"binding {step!r} has no bound event")
                if event.endpoint_id != self.endpoint_id or event.os != self.os:
                    raise _Unrepresentable(f"bound event {event_id} belongs to {event.endpoint_id}/{event.os}")
            if event_id not in seen:
                seen.add(event_id)
                bound.append(event)
            elif validate:
                first = next(e for e in bound if e.event_id == event_id)
                if not events_agree(first, event):
                    raise _Unrepresentable(f"event {event_id} is bound twice with different content; "
                                           "one event id is one event")
        return bound

    def _preflight(self, body: Mapping[str, Any], chosen: list[HostEvent], detected_at: datetime) -> None:
        """Admission check: the incident must survive the exact publication path (``_validate`` and ``_canonical``),
        and every evidence event must come back from the published JSON equal to the observed ``HostEvent``.

        A lone surrogate cannot be encoded as UTF-8, and JSON has no exact form for NaN or infinity, sets, tuples,
        bytes or non-string keys, which the JSON dump would otherwise rewrite silently. Nothing is repaired or
        replaced: such an incident is rejected (``_Unserializable``). Only ``attributes`` can hold such values in
        practice; every other field is a contract-typed string or number, and a bad string fails the encoding.
        The incident id does not exist yet: a fixed ASCII stand-in matching its pattern changes nothing here."""
        probe = {**body, "incident_id": f"{self.endpoint_id}:INC-PREFLIGHT"}
        try:
            document = self._validate(probe, version=1, status="open", updated_at=detected_at)
        except _SchemaViolation as exc:
            # The HostEvent model accepts what host_event.schema.json refuses (for example an event id that does not
            # match its pattern). A violation located only inside evidence events is bad input, not a builder defect.
            if all(_EVIDENCE_EVENT_PATH.match(problem) for problem in exc.problems):
                raise _Unrepresentable(f"an evidence event violates host_event.schema.json: {exc.problems[0]!r}") from exc
            raise
        try:
            published = json.loads(_canonical(document))
        except ValueError as exc:       # UnicodeEncodeError for a lone surrogate
            raise _Unserializable(f"the incident cannot be encoded as UTF-8 JSON: {type(exc).__name__}: {exc!r}") from exc
        for item, event in zip(published["evidence"], chosen, strict=True):
            if item["event"] != event.model_dump(mode="python", exclude_none=True):
                raise _Unserializable(f"event {event.event_id!r} would not be published as observed: a value has no "
                                      "exact JSON form (NaN, infinity, a set, a tuple, bytes or a non-string key)")

    @staticmethod
    def _unwitnessed_values(match: EngineMatch, bound: list[HostEvent]) -> int:
        """Counted values of a threshold match that have no bound witness (0 for other rule kinds).

        The engine binds one witness per value counted in the reported window plus the trigger (which may be a second
        event of a value already witnessed), so without truncation the bound events cover exactly ``distinct_count``
        values. They cover fewer only when ``max_threshold_bindings`` cut witnesses of counted values. Values are
        compared with the engine's own canonicalization. This sees ONLY that loss: a cut that removed a redundant
        second witness, and anything lost before counting (evicted values, witnesses or keys, late events), leave no
        trace in the match and are visible only in ``EngineStats``."""
        if match.rule.kind != "threshold" or match.distinct_count is None:
            return 0
        field_path = match.rule.threshold.distinct_field
        values = {_canonical_value(event, field_path) for event in bound}
        if None in values or _UNUSABLE in values:
            raise _Unrepresentable(f"a bound event has no countable {field_path}")
        if len(values) > match.distinct_count:
            raise _Unrepresentable(f"bound events cover {len(values)} values, more than distinct_count="
                                   f"{match.distinct_count}")
        return match.distinct_count - len(values)

    @staticmethod
    def _required_lineage(match: EngineMatch, relationships: list[dict[str, Any]], contradicted: set[tuple[str, str]],
                          gaps: _Gaps) -> bool:
        """True when a lineage the rule REQUIRES cannot be established from the published relationships.

        A sequence step with ``child_of`` (one generation) or ``descendant_of`` (``max_depth`` generations) holds only
        if the process of its bound event reaches the process of the ``of`` step by following published ``PARENT_OF``
        relationships upward. A link that is omitted (no included event names the parent) or definitively
        contradicted (a natively identified event of the child names another parent; an uncertain attribution does
        not count) breaks the chain. An inferred link does not: it is evidence-backed, the doubt is
        already medium. ``same`` needs no relationship (equal process ids of the two bound events), and single and
        threshold rules have no lineage. The check uses only the published incident and the rule definition, so an
        auditor can repeat it without the graph. The engine verified the lineage on the graph, so this is a valid
        detection whose required condition the incident cannot prove, not an invalid one."""
        rule = match.rule
        if rule.kind != "sequence":
            return False
        parent_of = {r["to"]: r["from"] for r in relationships if r["type"] == "PARENT_OF"}
        unestablished = False
        for step in rule.steps:
            lineage = step.lineage
            child_event, of_event = match.events.get(step.name), match.events.get(lineage.of) if lineage else None
            if lineage is None or lineage.relation == "same" or child_event is None or of_event is None:
                continue
            child, target = child_event.process_instance_id, of_event.process_instance_id
            if child == target:                          # descendant_of with include_self
                continue
            current, reached = child, False
            for _ in range(1 if lineage.relation == "child_of" else lineage.max_depth):
                parent = parent_of.get(current)
                if parent is None or (parent, current) in contradicted:
                    break
                if parent == target:
                    reached = True
                    break
                current = parent
            if not reached:
                unestablished = True
                gaps.add("PARENT_NOT_OBSERVED", f"required lineage of step {step.name} ({lineage.relation} {lineage.of}) "
                         f"is not established by the published relationships between {child} and {target}",
                         [child, target], on_path=True)
        return unestablished

    @staticmethod
    def _chain(graph: ProcessGraph, pid: str, stop: set[str]) -> list[GraphNode]:
        """Ancestors of ``pid`` up to (excluding) the first one already in ``stop``; empty if the chain never gets
        there within ``_PATH_LIMIT`` generations (a missing parent, no parent, or a cycle)."""
        chain: list[GraphNode] = []
        seen = {pid}
        current = graph.get(pid)
        for _ in range(_PATH_LIMIT):
            parent_id = current.parent_process_instance_id if current is not None else None
            if parent_id is None or parent_id in seen:
                return []
            if parent_id in stop:
                return chain
            parent = graph.get(parent_id)
            if parent is None:
                return []
            chain.append(parent)
            seen.add(parent_id)
            current = parent
        return []

    @staticmethod
    def _ancestry_gaps(parents: Mapping[str, GraphNode | None], match: EngineMatch, order: list[str],
                       nodes: Mapping[str, GraphNode], path: set[str], bound: list[HostEvent], gaps: _Gaps) -> None:
        """Parent gaps for the root, the bound processes and the chains between them (README, "Unresolved ancestry").
        Read right after ``evaluate``: the node keeps only the first reason, so bound events are inspected too."""
        root_id = match.root_process_instance_id
        reasons_from_events: dict[str, str] = {}
        for event in bound:
            reason = event.attributes.get("parent_unresolved")
            if isinstance(reason, str) and reason:
                reasons_from_events.setdefault(event.process_instance_id, reason)
        for pid in order:
            if pid not in path:
                continue
            node = nodes[pid]
            reason = node.parent_unresolved or reasons_from_events.get(pid)
            sensor = f" (sensor reported: {reason})" if reason else ""
            parent_id = node.parent_process_instance_id
            parent = parents.get(parent_id) if parent_id is not None else None
            if pid == root_id:
                if parent_id is None:
                    if reason:
                        gaps.add("PARENT_NOT_OBSERVED", f"the parent of the root {pid} was not resolved{sensor}", [pid])
                    else:
                        # No source field establishes whether such a process has a parent, so unknown stays unknown.
                        # That includes parent PID 0: its meaning from a sensor is not established. The code is the
                        # contract's ancestry gap; the message must not assert that a parent existed.
                        said = "none" if node.ppid is None else node.ppid
                        gaps.add("PARENT_NOT_OBSERVED", f"the ancestry of the root {pid} is unknown: the process graph "
                                 f"links no parent identity to it (reported parent PID: {said}), which does not show "
                                 "whether it has a parent", [pid])
                elif parent is None:
                    gaps.add("PARENT_NOT_OBSERVED", f"parent {parent_id} of the root {pid} is not in the process graph "
                             f"(never observed, or evicted){sensor}", [parent_id, pid])
                elif parent.placeholder:
                    gaps.add("PARENT_NOT_OBSERVED", f"parent {parent_id} of the root {pid} was never observed starting "
                             f"(placeholder){sensor}", [parent_id, pid])
                elif reason:
                    gaps.add("OTHER", f"the sensor once reported the ancestry of the root {pid} as unresolved "
                             f"({reason}); its parent {parent_id} is now observed", [pid])
                continue
            if parent_id is None:
                gaps.add("PARENT_NOT_OBSERVED", f"the parent of {pid} was not observed{sensor}", [pid], on_path=True)
            elif parent is None:
                gaps.add("PARENT_NOT_OBSERVED", f"parent {parent_id} of {pid} is not in the process graph (never "
                         f"observed, or evicted){sensor}", [parent_id, pid], on_path=True)
            elif parent.placeholder:
                gaps.add("PARENT_NOT_OBSERVED", f"parent {parent_id} of {pid} was never observed starting "
                         f"(placeholder){sensor}", [parent_id, pid], on_path=True)
            elif reason:
                gaps.add("OTHER", f"the sensor once reported the ancestry of {pid} as unresolved ({reason}); its parent "
                         f"{parent_id} is now observed", [pid])

    @staticmethod
    def _relationships(order: list[str], nodes: Mapping[str, GraphNode], chosen: list[HostEvent],
                       by_process: Mapping[str, list[HostEvent]], path: set[str],
                       gaps: _Gaps) -> tuple[list[dict[str, Any]], set[tuple[str, str]]]:
        """Every edge cites at least one included event (docs/07 section 2.8); a parent link that none states is
        omitted and reported as a gap. A PARENT_OF link is observed only when the child's own included process_start
        names the parent (docs/02 section 2), both identities are trustworthy, and no included event of the child
        contradicts it. Ancestry doubt about a process on the matched path lowers confidence. Also returns the
        (parent, child) pairs whose link is DEFINITIVELY contradicted (see the comment on ``firm`` below)."""
        included = set(order)
        out: list[dict[str, Any]] = []
        contradicted: set[tuple[str, str]] = set()
        for pid in order:
            node = nodes[pid]
            parent_id = node.parent_process_instance_id
            if parent_id is None or parent_id not in included:
                continue
            parent = nodes[parent_id]
            events = by_process.get(pid, [])     # included events of the child; seeded starts are never included
            candidates = [e for e in events if e.parent_process_instance_id == parent_id]
            if not candidates:
                gaps.add("PARENT_NOT_OBSERVED", f"the PARENT_OF link {parent_id} -> {pid} is omitted: no included event "
                         "of the child names this parent (its parent_process_instance_id comes from the process graph)",
                         [parent_id, pid], on_path=pid in path)
                continue
            # The strongest statement: the child's start, then a natively identified event, earliest first.
            support = min(candidates, key=lambda e: (e.event_type != "process_start", _inferred_resolution(e) is not None))
            doubts = []
            if support.event_type != "process_start":
                start = ("does not name this parent" if any(e.event_type == "process_start" for e in events)
                         else "is not included")
                doubts.append(f"the child's process start {start}; its {support.event_type} event names the parent")
                gaps.add("PARENT_NOT_OBSERVED", f"the process start of {pid} {start}: its link to {parent_id} rests on "
                         f"a {support.event_type} event", [parent_id, pid], on_path=pid in path)
            resolution = _inferred_resolution(support) or _stored_resolution(node)
            if resolution is not None:
                doubts.append(f"the child's identity was resolved by {resolution!r}, not natively")
            if node.placeholder:
                doubts.append("the child is a placeholder: its start was not observed")
            if parent.placeholder:
                doubts.append("the parent is a placeholder: its start was not observed")
            elif (parent_resolution := _stored_resolution(parent)) is not None:
                doubts.append(f"the parent's identity was resolved by {parent_resolution!r}, not natively")
            # Only a positive parent PID observes anything: 0 is the graph's own "unknown" marker, no source establishes
            # that a sensor's 0 means "no parent", and a negative value is not a PID (the Linux adapter drops it).
            parent_pid = None if parent.placeholder or parent.pid <= 0 else parent.pid

            def others(group: list[HostEvent]) -> tuple[list[str], list[int]]:
                return (sorted({e.parent_process_instance_id for e in group} - {None, parent_id}),
                        sorted({e.ppid for e in group if e.ppid is not None and e.ppid > 0 and parent_pid is not None}
                               - {parent_pid}))

            # A definitive contradiction needs a natively identified observation of a process the graph saw starting.
            # An event whose identity attribution is uncertain (pid_start_time, unknown, any non-native resolution) or
            # any event of a placeholder child can disagree, and is disclosed, but proves nothing about the ancestry.
            firm = [] if node.placeholder else [e for e in events if _inferred_resolution(e) is None]
            soft = [e for e in events if e not in firm]
            firm_parents, firm_ppids = others(firm)
            soft_parents, soft_ppids = others(soft)
            if firm_parents or firm_ppids or soft_parents or soft_ppids:
                all_parents = sorted({*firm_parents, *soft_parents})
                said = ", ".join([*all_parents, *(f"parent PID {p}" for p in sorted({*firm_ppids, *soft_ppids}))])
                if firm_parents or firm_ppids:
                    contradicted.add((parent_id, pid))
                    doubts.append(f"included events of the child disagree about its parent ({said})")
                    gaps.add("PARENT_NOT_OBSERVED", f"included events of {pid} disagree about its parent: {parent_id} "
                             f"(pid {parent.pid}) and {said}", [parent_id, pid, *all_parents], on_path=pid in path)
                else:
                    doubts.append(f"included events of the child with an uncertain identity attribution name another "
                                  f"parent ({said}); this does not disprove the link")
                    gaps.add("PARENT_NOT_OBSERVED", f"included events of {pid} with an uncertain identity attribution "
                             f"name another parent ({said}): the link to {parent_id} (pid {parent.pid}) stands as "
                             "inferred", [parent_id, pid, *all_parents], on_path=pid in path)
            out.append(Relationship(**{"type": "PARENT_OF", "from": parent_id, "to": pid,
                                       "basis": "inferred" if doubts else "observed",
                                       "evidence_event_ids": [support.event_id], "note": "; ".join(doubts) or None})
                       .model_dump(mode="json", by_alias=True, exclude_none=True))
        grouped: dict[tuple[str, str, str, str], dict[str, Any]] = {}
        for event in chosen:
            if event.event_type == "file_access":
                kind, target = "ACCESSED_FILE", f"file:{event.file.path}"
            elif event.event_type == "network_connect" and event.network.direction == "outbound":
                kind, target = "CONNECTED_TO", f"net:{event.network.dst_ip}:{event.network.dst_port}/{event.network.protocol}"
            elif event.event_type == "dns_query":
                kind, target = "RESOLVED", f"dns:{event.dns.query}"
            else:
                continue
            resolution = _inferred_resolution(event) or _stored_resolution(nodes[event.process_instance_id])
            # Missing identity metadata counts as native only for a process the graph saw starting.
            note = (f"the process identity was resolved by {resolution!r}, not natively" if resolution is not None else
                    "the process is a placeholder: its start was not observed"
                    if nodes[event.process_instance_id].placeholder else None)
            basis = "observed" if note is None else "inferred"
            key = (kind, event.process_instance_id, target, basis)
            if key not in grouped:
                grouped[key] = {"type": kind, "from": event.process_instance_id, "to": target, "basis": basis,
                                "evidence_event_ids": []}
                if note is not None:
                    grouped[key]["note"] = note
            grouped[key]["evidence_event_ids"].append(event.event_id)
        for item in grouped.values():
            out.append(Relationship(**item).model_dump(mode="json", by_alias=True, exclude_none=True))
        return out, contradicted

    @staticmethod
    def _connections(chosen: list[HostEvent], gaps: _Gaps) -> tuple[list[dict[str, Any]], int]:
        out: list[dict[str, Any]] = []
        ids: set[str] = set()
        omitted = 0
        for event in chosen:
            if event.event_type != "network_connect":
                continue
            net = event.network
            try:
                ipaddress.ip_address(net.src_ip)
                ipaddress.ip_address(net.dst_ip)
            except ValueError:
                omitted += 1
                gaps.add("OTHER", f"connection of event {event.event_id} not listed: its addresses "
                         f"{net.src_ip!r} -> {net.dst_ip!r} do not parse", [event.event_id])
                continue
            connection_id = _connection_id(event.event_id)
            if connection_id in ids:
                raise _Unrepresentable(f"connection id collision for event {event.event_id}")
            ids.add(connection_id)
            out.append(HostConnection(
                connection_id=connection_id, process_instance_id=event.process_instance_id, protocol=net.protocol,
                src_ip=net.src_ip, src_port=net.src_port, dst_ip=net.dst_ip, dst_port=net.dst_port,
                direction=net.direction, first_seen_utc=format_utc(parse_utc(event.timestamp_utc)),
                evidence_event_ids=[event.event_id]).model_dump(mode="json", exclude_none=True))
        return out, omitted

    @staticmethod
    def _node(node: GraphNode, role: str) -> dict[str, Any]:
        return ContractProcessNode(
            process_instance_id=node.process_instance_id, parent_process_instance_id=node.parent_process_instance_id,
            pid=node.pid, binary=node.binary, command_line=node.command_line, user=node.user, sha256=node.sha256,
            start_time_utc=format_utc(node.start_time_utc) if node.start_time_utc else None,
            end_time_utc=format_utc(node.end_time_utc) if node.end_time_utc else None,
            placeholder=node.placeholder, role=role).model_dump(mode="json", exclude_none=True)

    @staticmethod
    def _local_response(match: EngineMatch) -> dict[str, Any]:
        response = match.rule.response
        if response is None:
            return {"action": "none", "status": "not_requested"}
        out = {"action": response.action, "status": "not_requested",
               "detail": f"rule {match.rule.id} requests {response.action}; not submitted: A4a has no response gate "
                         "(A6), nothing was executed or evaluated"}
        if match.response_target_process_id is not None:
            out["target_process_instance_id"] = match.response_target_process_id
        return out
