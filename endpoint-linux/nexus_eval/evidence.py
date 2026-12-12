"""Audit internal evidence against the claims in a canonical incident."""

from collections import defaultdict
from collections.abc import Callable
from datetime import datetime, timedelta
from functools import cache, partial
from ipaddress import ip_address
from pathlib import Path

from nexus_endpoint_core.predicates import evaluate_predicate
from nexus_endpoint_core.rules import Lineage, Predicate, Rule, Step, load_rules

from nexus_contracts import (
    EvidenceItem,
    HostConnection,
    HostEvent,
    Incident,
    NetworkInfo,
    ProcessNode,
    Relationship,
)
from nexus_contracts.models import RuleMatch

from .inputs import SINGLE_PROCESS_SCENARIOS, InputError, InputIO, address, utc

NETWORK_FIELDS = ("protocol", "direction", "src_ip", "src_port", "dst_ip", "dst_port")
IDENTITY_GAP = "IDENTITY_INFERRED"
PARENT_GAP = "PARENT_NOT_OBSERVED"


def normalized_ip(value: str) -> str | None:
    try:
        return address(value)
    except ValueError:
        return None


def network_tuple(record: NetworkInfo | HostConnection) -> dict[str, str | int | None]:
    values = {key: getattr(record, key) for key in NETWORK_FIELDS}
    for key in ("src_ip", "dst_ip"):
        values[key] = normalized_ip(values[key])
    return values


def target_tuple(value: str) -> tuple[str, int, str] | None:
    if not value.startswith("net:"):
        return None
    remote, slash, protocol = value[4:].rpartition("/")
    host, colon, port = remote.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    ip = normalized_ip(host)
    if (
        slash
        and colon
        and ip
        and protocol in {"TCP", "UDP"}
        and port.isascii()
        and port.isdecimal()
        and len(port) <= 5
        and int(port) <= 65535
    ):
        return ip, int(port), protocol
    return None


def remote_tuple(record: NetworkInfo | HostConnection) -> tuple[str | None, int, str]:
    side = "src" if record.direction == "inbound" else "dst"
    return (
        normalized_ip(getattr(record, f"{side}_ip")),
        getattr(record, f"{side}_port"),
        record.protocol,
    )


RULE_DIRECTORY = Path(__file__).resolve().parents[2] / "contracts/rules"


@cache
def _rules(directory: Path) -> dict[tuple[str, str], Rule]:
    try:
        rules = load_rules(directory, strict=True)
    except OSError as exc:
        raise InputIO(f"RULE_METADATA_UNAVAILABLE: {directory}: {exc}") from exc
    except ValueError as exc:
        raise InputError(f"RULE_METADATA_INVALID: {directory}: {exc}") from exc
    return {(rule.id, rule.version): rule for rule in rules}


def canonical_rules() -> dict[tuple[str, str], Rule]:
    """(rule_id, rule_version) -> the canonical rule of contracts/rules."""
    return _rules(RULE_DIRECTORY)


def rule_steps() -> dict[tuple[str, str], dict[str, Step]]:
    return {
        key: {step.name: step for step in rule.steps}
        for key, rule in _rules(RULE_DIRECTORY).items()
    }


def check_predicate(predicate: Predicate, event: HostEvent) -> bool | None:
    # Only audit static Linux binding fields for which the canonical semantics
    # are available. Sequence evaluation belongs to Endpoint Core.
    record = event.model_dump()
    value = record
    for key in predicate.field.split("."):
        if not isinstance(value, dict) or key not in value:
            return None
        value = value[key]
    if value is None:
        return None
    if predicate.op == "equals":
        return value == predicate.operand
    if not isinstance(value, str):
        return None
    if predicate.op == "prefix_any":
        return value.startswith(predicate.operand)
    if predicate.op == "endswith_any":
        return value.endswith(predicate.operand)
    if predicate.op == "not_in_cidr":
        try:
            return all(ip_address(value) not in block for block in predicate.compiled)
        except ValueError:
            return None
    return None


def unsupported(event: HostEvent) -> bool:
    return "identity_resolution" in event.attributes and event.attributes[
        "identity_resolution"
    ] not in ("native", "placeholder", "pid_start_time", "unknown")


def inferred_identity(event: HostEvent) -> bool:
    return (
        event.attributes.get("identity_resolution")
        in ("pid_start_time", "placeholder", "unknown")
        or event.attributes.get("placeholder") is True
        or unsupported(event)
    )


def process_times(
    node: ProcessNode, events: list[HostEvent]
) -> tuple[datetime | None, datetime | None]:
    starts = {
        utc(event.process_start_time_utc or event.timestamp_utc)
        for event in events
        if (event.event_type == "process_start" or event.process_start_time_utc)
        and not inferred_identity(event)
    }
    start = utc(node.start_time_utc) if node.start_time_utc else None
    end = utc(node.end_time_utc) if node.end_time_utc else None
    if start is None and len(starts) == 1:
        start = next(iter(starts))
    if end is None:
        ends = {
            utc(ev.timestamp_utc)
            for ev in events
            if ev.event_type == "process_exit" and not inferred_identity(ev)
        }
        if len(ends) == 1:
            end = next(iter(ends))
    return start, end


class Evidence:
    """Index unambiguous references once for auditing and claim extraction."""

    def __init__(self, incident: Incident) -> None:
        self.incident = incident
        self.findings: list[dict[str, str]] = []
        self.nodes: dict[str, ProcessNode] = {}
        self.ambiguous_node_ids: set[str] = set()
        self.items: dict[str, EvidenceItem] = {}
        self.by_process: dict[str, list[HostEvent]] = defaultdict(list)
        self.conflicted_processes: set[str] = set()
        self.parent_lifetime_conflicts: dict[str, set[str]] = defaultdict(set)
        self.inferred = False
        self._index()

    def add(
        self, code: str, location: str, detail: str, reference: str | None = None
    ) -> None:
        finding = {"code": code, "location": location, "detail": detail}
        if reference is not None:
            finding["reference"] = reference
        self.findings.append(finding)

    def local_id(self, identity: str) -> bool:
        endpoint, sep, native = identity.partition(":")
        return bool(sep and native and endpoint == self.incident.endpoint_id)

    def _index(self) -> None:
        nodes: dict[str, list[ProcessNode]] = defaultdict(list)
        evidence_ids: dict[str, list[tuple[int, EvidenceItem]]] = defaultdict(list)
        for node in self.incident.process_nodes:
            nodes[node.process_instance_id].append(node)
        for identity, entries in nodes.items():
            if not self.local_id(identity):
                self.add(
                    "FOREIGN_PROCESS_NAMESPACE",
                    "process_nodes",
                    "Process ID conflicts with the incident endpoint.",
                    identity,
                )
                continue
            if len(entries) == 1:
                self.nodes[identity] = entries[0]
            else:
                self.ambiguous_node_ids.add(identity)
                self.add(
                    "DUPLICATE_PROCESS_INSTANCE_ID",
                    "process_nodes",
                    "Process ID is not unique.",
                    identity,
                )
        for index, item in enumerate(self.incident.evidence):
            outer, inner = item.event_id, item.event.event_id
            evidence_ids[outer].append((index, item))
            if outer != inner:
                evidence_ids[inner].append((index, item))
                self.add(
                    "EVIDENCE_ID_MISMATCH",
                    f"evidence/{index}",
                    "Outer and nested IDs differ.",
                    outer,
                )
        self.evidence_ids = set(evidence_ids)
        self.replayed_evidence_ids: set[str] = set()
        for identity, entries in evidence_ids.items():
            if len(entries) > 1:
                contradictory = any(
                    item.event != entries[0][1].event for _, item in entries[1:]
                )
                if contradictory:
                    self.conflicted_processes.update(
                        item.event.process_instance_id
                        for _, item in entries
                        if item.event.event_type in ("process_start", "process_exit")
                    )
                elif all(item == entries[0][1] for _, item in entries):
                    self.replayed_evidence_ids.add(identity)
                    continue
                code = (
                    "CONTRADICTORY_EVIDENCE_ID"
                    if contradictory
                    else "DUPLICATE_EVIDENCE_ID"
                )
                self.add(
                    code,
                    "evidence",
                    "Multiple evidence records claim this ID.",
                    identity,
                )
        for index, item in enumerate(self.incident.evidence):
            event = item.event
            location = f"evidence/{index}"
            if unsupported(event):
                if event.event_type == "process_start":
                    self.conflicted_processes.add(event.process_instance_id)
                self.add(
                    "UNSUPPORTED_IDENTITY_RESOLUTION",
                    location,
                    "Unrecognized identity resolution.",
                    item.event_id,
                )
                continue
            if not all(
                self.local_id(identity)
                for identity in (
                    event.event_id,
                    event.process_instance_id,
                    event.parent_process_instance_id,
                )
                if identity
            ):
                self.conflicted_processes.add(event.process_instance_id)
                self.add(
                    "FOREIGN_PROCESS_NAMESPACE",
                    location,
                    "Event identity conflicts with endpoint.",
                    item.event_id,
                )
                continue
            if not self.same_endpoint(event):
                self.conflicted_processes.add(event.process_instance_id)
                self.add(
                    "EVIDENCE_ENDPOINT_MISMATCH",
                    location,
                    "Evidence belongs to a different endpoint or OS.",
                    item.event_id,
                )
                continue
            node = self.nodes.get(event.process_instance_id)
            if node is None:
                self.add(
                    "EVIDENCE_PROCESS_MISSING",
                    location,
                    "Evidence has no unique incident process node.",
                    item.event_id,
                )
            elif (
                event.event_type == "process_start"
                and (
                    event.attributes.get("identity_resolution") == "placeholder"
                    or event.attributes.get("placeholder") is True
                )
                and event.pid == node.pid
                and event.binary == node.binary
            ):
                # A procFS snapshot is historical context, not a native start clock.
                pass
            elif not self.agrees(node, event):
                if not inferred_identity(event):
                    self.conflicted_processes.add(event.process_instance_id)
                self.add(
                    "EVIDENCE_PROCESS_MISMATCH",
                    location,
                    "Evidence PID, binary or lifetime conflicts with its node.",
                    item.event_id,
                )
                continue
            if (
                item.event_id == event.event_id
                and (
                    len(evidence_ids[item.event_id]) == 1
                    or item.event_id in self.replayed_evidence_ids
                )
                and item.event_id not in self.items
            ):
                self.items[item.event_id] = item
                if node is not None:
                    self.by_process[event.process_instance_id].append(event)

        for identity, events in self.by_process.items():
            node = self.nodes[identity]
            observed = [ev for ev in events if not inferred_identity(ev)]
            starts = {
                utc(ev.process_start_time_utc or ev.timestamp_utc)
                for ev in observed
                if ev.event_type == "process_start" or ev.process_start_time_utc
            }
            exits = {
                utc(ev.timestamp_utc)
                for ev in observed
                if ev.event_type == "process_exit"
            }
            if node.start_time_utc:
                starts.add(utc(node.start_time_utc))
            if node.end_time_utc:
                exits.add(utc(node.end_time_utc))
            # The same native instance has one lifetime. A procFS snapshot
            # does not provide a second native start.
            clocks = [utc(ev.timestamp_utc) for ev in observed]
            if (
                len(starts) > 1
                or len(exits) > 1
                or (clocks and starts and min(clocks) < max(starts))
                or (clocks and exits and max(clocks) > min(exits))
            ):
                self.conflicted_processes.add(identity)
                self.add(
                    "PROCESS_LIFETIME_CONFLICT",
                    "evidence",
                    "Incompatible native lifetime observations.",
                    identity,
                )
            ancestry = [ev for ev in observed if self.definitive_ancestry(ev)]
            parents = {
                ev.parent_process_instance_id
                for ev in ancestry
                if ev.parent_process_instance_id
            }
            ppids = {ev.ppid for ev in ancestry if ev.ppid is not None and ev.ppid > 0}
            if node.parent_process_instance_id:
                parents.add(node.parent_process_instance_id)
            ppids.update(
                self.nodes[parent].pid
                for parent in parents
                if parent in self.nodes
                and not self.nodes[parent].placeholder
                and self.nodes[parent].pid > 0
            )
            if len(ppids) > 1 or len(parents) > 1 or identity in parents:
                self.conflicted_processes.add(identity)
                self.add(
                    "PROCESS_ANCESTRY_CONFLICT",
                    "evidence",
                    "Incompatible native parent observations.",
                    identity,
                )

        # Use the resolved instance's bounds, never another node with its PID.
        # Compare at native child start. A procFS snapshot cannot time ancestry.
        lifetimes = {
            identity: process_times(node, self.by_process.get(identity, []))
            for identity, node in self.nodes.items()
            if not node.placeholder and identity not in self.conflicted_processes
        }
        for identity, (child_start, _) in lifetimes.items():
            if child_start is None:
                continue
            parent_ids = {
                event.parent_process_instance_id
                for event in self.by_process.get(identity, [])
                if self.definitive_ancestry(event)
            }
            parent_ids.add(self.nodes[identity].parent_process_instance_id)
            for parent_id in sorted(parent_ids - {None}):
                if parent_id not in lifetimes:
                    continue
                parent_start, parent_end = lifetimes[parent_id]
                if (parent_start and child_start < parent_start) or (
                    parent_end and child_start > parent_end
                ):
                    self.parent_lifetime_conflicts[identity].add(parent_id)
                    self.add(
                        "PARENT_PROCESS_LIFETIME_CONFLICT",
                        "process_nodes",
                        f"Parent {parent_id} was outside its recorded lifetime at child start.",
                        identity,
                    )

    def same_endpoint(self, event: HostEvent) -> bool:
        return (
            event.endpoint_id == self.incident.endpoint_id
            and event.os == self.incident.os
        )

    @staticmethod
    def agrees(node: ProcessNode, event: HostEvent) -> bool:
        if node.pid != event.pid or node.binary != event.binary:
            return False
        if node.start_time_utc and event.process_start_time_utc:
            tolerance = timedelta(
                milliseconds=(
                    10
                    if event.attributes.get("identity_resolution") == "pid_start_time"
                    else 0
                )
            )
            if (
                abs(utc(node.start_time_utc) - utc(event.process_start_time_utc))
                > tolerance
            ):
                return False
        time = utc(event.timestamp_utc)
        return (node.start_time_utc is None or utc(node.start_time_utc) <= time) and (
            node.end_time_utc is None or time <= utc(node.end_time_utc)
        )

    def event(self, identity: str) -> HostEvent | None:
        item = self.items.get(identity)
        if (
            item
            and item.event.process_instance_id in self.nodes
            and item.event.process_instance_id not in self.conflicted_processes
        ):
            return item.event
        return None

    def single_process_witnesses(self, match: RuleMatch) -> tuple[list[HostEvent], str]:
        """Check the published L2 sequence or L3 witness set, without replaying detections."""
        rule = _rules(RULE_DIRECTORY).get((match.rule_id, match.rule_version))
        if rule is None or self.incident.os != "linux" or "linux" not in rule.os:
            return [], "Canonical Linux rule metadata unavailable."
        threshold = rule.threshold
        if match.rule_id == SINGLE_PROCESS_SCENARIOS["L3"]:
            if (
                rule.kind != "threshold"
                or threshold is None
                or threshold.scope.kind != "process"
                or threshold.event_type != "network_connect"
                or threshold.group_by != "network.dst_ip"
                or threshold.distinct_field != "network.dst_port"
                or any(pred.op == "regex" for pred in threshold.where)
            ):
                return [], "This threshold witness format is unsupported."
            bindings = list(match.bindings.values())
            expected = [(threshold.event_type, threshold.where)] * len(bindings)
            window = threshold.window_seconds
        else:
            start, connect = rule.steps if len(rule.steps) == 2 else (None, None)
            if (
                rule.kind != "sequence"
                or not rule.ordered
                or start is None
                or connect is None
                or start.event_type != "process_start"
                or start.lineage is not None
                or connect.event_type != "network_connect"
                or connect.lineage is None
                or connect.lineage.relation != "same"
                or connect.lineage.of != start.name
                or rule.window_seconds is None
                or any(pred.op == "regex" for step in rule.steps for pred in step.where)
            ):
                return [], "This single-process sequence format is unsupported."
            if set(match.bindings) != {start.name, connect.name}:
                return (
                    [],
                    "The declared sequence bindings are incomplete or unexpected.",
                )
            bindings = [match.bindings[step.name] for step in rule.steps]
            expected = [(step.event_type, step.where) for step in rule.steps]
            window = rule.window_seconds
        if not bindings or len(set(bindings)) != len(bindings):
            return [], "Witness bindings must reference distinct evidence IDs."
        witnesses: list[HostEvent] = []
        for ref, (kind, predicates) in zip(bindings, expected, strict=True):
            event = self.event(ref)
            if event is None or self.items[ref].role != "matched":
                return [], "A witness reference lacks usable matched evidence."
            if event.event_type != kind or not all(
                evaluate_predicate(pred, event) for pred in predicates
            ):
                return (
                    [],
                    "A witness contradicts the declared event type or predicates.",
                )
            if not self.within_process_lifetime(
                event.process_instance_id, utc(event.timestamp_utc)
            ):
                return [], "A witness falls outside its process lifetime."
            witnesses.append(event)
        moments = [utc(event.timestamp_utc) for event in witnesses]
        if len({event.process_instance_id for event in witnesses}) != 1:
            return [], "Witnesses do not identify one process instance."
        if (
            max(moments) != utc(match.matched_at_utc)
            or max(moments) - min(moments) > timedelta(seconds=window)
            or (threshold is None and moments != sorted(moments))
        ):
            return (
                [],
                "Witness timing disagrees with the rule window, order, or match time.",
            )
        if threshold is not None:
            networks = [event.network for event in witnesses]
            if any(network is None for network in networks):
                return [], "A threshold witness is missing its network observation."
            groups = {normalized_ip(network.dst_ip) for network in networks if network}
            ports = {network.dst_port for network in networks if network}
            if len(groups) != 1 or groups & {None, "0.0.0.0", "::"}:
                return [], "Threshold witnesses do not establish one destination group."
            if 0 in ports or len(ports) < threshold.min_distinct:
                return (
                    [],
                    "Threshold witnesses do not establish enough distinct destination ports.",
                )
        return witnesses, "Published witnesses meet the declared rule conditions."

    def definitive_ancestry(self, event: HostEvent) -> bool:
        """Combine event attribution with the incident's process identity."""
        node = self.nodes.get(event.process_instance_id)
        return (
            node is not None and not node.placeholder and not inferred_identity(event)
        )

    def parent_support(self, edge: Relationship, event: HostEvent) -> bool:
        if (
            event.process_instance_id != edge.to
            or event.parent_process_instance_id != edge.from_
        ):
            return False
        if event.event_type != "process_start" and (
            self.incident.os != "linux"
            or edge.basis != "inferred"
            or (
                inferred_identity(event)
                and not (
                    event.attributes.get("identity_resolution") == "pid_start_time"
                    and event.attributes.get("placeholder") is not True
                )
            )
        ):
            return False
        parent = self.nodes.get(edge.from_)
        return (
            parent is None
            or parent.placeholder
            or parent.pid <= 0
            or event.ppid is None
            or event.ppid <= 0
            or event.ppid == parent.pid
        )

    def edge_support(self, edge: Relationship, event: HostEvent) -> bool:
        if edge.type == "PARENT_OF":
            return self.parent_support(edge, event)
        if event.process_instance_id != edge.from_:
            return False
        if edge.type == "ACCESSED_FILE":
            return (
                event.event_type == "file_access"
                and event.file is not None
                and edge.to == f"file:{event.file.path}"
            )
        if edge.type == "CONNECTED_TO":
            return (
                event.event_type == "network_connect"
                and event.network is not None
                and target_tuple(edge.to) is not None
                and remote_tuple(event.network) == target_tuple(edge.to)
            )
        return (
            event.event_type == "dns_query"
            and event.dns is not None
            and edge.to == f"dns:{event.dns.query}"
        )

    def connection_within_lifetime(self, conn: HostConnection) -> bool:
        return self.within_process_lifetime(
            conn.process_instance_id, utc(conn.first_seen_utc)
        )

    def within_process_lifetime(self, identity: str, timestamp: datetime) -> bool:
        node = self.nodes.get(identity)
        if node is None:
            return False
        start, end = process_times(node, self.by_process.get(identity, []))
        return (start is None or start <= timestamp) and (
            end is None or timestamp <= end
        )

    @staticmethod
    def connection_support(conn: HostConnection, event: HostEvent) -> bool:
        if event.event_type != "network_connect" or event.network is None:
            return False
        claimed = network_tuple(conn)
        return (
            event.process_instance_id == conn.process_instance_id
            and None not in claimed.values()
            and claimed == network_tuple(event.network)
            and utc(event.timestamp_utc) == utc(conn.first_seen_utc)
        )

    def check_refs(
        self,
        references: list[str],
        location: str,
        supports: Callable[[HostEvent], bool],
        irrelevant: str,
    ) -> None:
        if not references:
            self.add(
                "MISSING_EVIDENCE_REFERENCES",
                location,
                "At least one evidence reference is required.",
            )
        seen = set()
        for identity in references:
            if identity in seen:
                self.add(
                    "DUPLICATE_EVIDENCE_REFERENCE",
                    location,
                    "Reference is repeated here.",
                    identity,
                )
                continue
            seen.add(identity)
            event = self.event(identity)
            if identity not in self.evidence_ids:
                self.add(
                    "UNKNOWN_EVIDENCE_ID",
                    location,
                    "Referenced event ID is absent.",
                    identity,
                )
            elif event is None:
                self.add(
                    "UNUSABLE_EVIDENCE_REFERENCE",
                    location,
                    "Referenced event has invalid or ambiguous identity.",
                    identity,
                )
            elif not supports(event):
                self.add(
                    irrelevant, location, "Event does not support this claim.", identity
                )

    def require_gap(
        self, codes: tuple[str, ...], related: set[str], location: str
    ) -> bool:
        present = any(
            gap.code in codes
            and (not gap.related or not related.isdisjoint(gap.related))
            for gap in self.incident.gaps
        )
        if not present:
            self.add(
                "MISSING_UNCERTAINTY_GAP",
                location,
                f"Expected a relevant {' or '.join(codes)} gap.",
            )
        return present

    def audit_edge(self, index: int, edge: Relationship) -> tuple[bool, bool]:
        location = f"relationships/{index}"
        before_refs = len(self.findings)
        self.check_refs(
            edge.evidence_event_ids,
            location,
            lambda ev: self.edge_support(edge, ev),
            "IRRELEVANT_RELATIONSHIP_EVIDENCE",
        )
        process_ids = (
            {edge.from_, edge.to} if edge.type == "PARENT_OF" else {edge.from_}
        )
        if process_ids & self.conflicted_processes or (
            edge.type == "PARENT_OF"
            and (
                edge.to in self.parent_lifetime_conflicts
                or self.parent_lifetime_conflict(edge.to, edge.from_)
            )
        ):
            self.add(
                "RELATIONSHIP_IDENTITY_CONFLICT",
                location,
                "Relationship depends on a disputed process identity.",
            )
        missing = process_ids - self.nodes.keys()
        if missing:
            self.add(
                "RELATIONSHIP_PROCESS_MISSING",
                location,
                "A process endpoint has no unique node.",
            )
        events = [self.event(ref) for ref in edge.evidence_event_ids]
        if edge.type == "CONNECTED_TO":
            for event in events:
                if (
                    event
                    and event.event_type == "network_connect"
                    and event.process_instance_id == edge.from_
                    and not self.within_process_lifetime(
                        event.process_instance_id, utc(event.timestamp_utc)
                    )
                ):
                    self.add(
                        "NETWORK_EVENT_PROCESS_LIFETIME_CONFLICT",
                        location,
                        "Network event occurred outside the source process's recorded lifetime.",
                        event.event_id,
                    )
        valid_refs = len(self.findings) == before_refs
        events = [event for event in events if event and self.edge_support(edge, event)]
        identity_inferred = any(inferred_identity(ev) for ev in events) or any(
            self.nodes[pid].placeholder for pid in process_ids - missing
        )
        unresolved_parent = edge.type == "PARENT_OF" and (
            bool(missing)
            or not any(
                ev.event_type == "process_start" and self.definitive_ancestry(ev)
                for ev in events
            )
        )
        related = process_ids | set(edge.evidence_event_ids)
        fallback_refs = [
            ev
            for ev in events
            if edge.type == "PARENT_OF"
            and ev.event_type != "process_start"
            and ev.attributes.get("identity_resolution") == "pid_start_time"
        ]
        fallback_documented = True
        for event in fallback_refs:
            fallback_documented &= self.require_gap(
                (IDENTITY_GAP,), {event.event_id, event.process_instance_id}, location
            )
        if identity_inferred and not fallback_refs:
            self.require_gap(
                (
                    (IDENTITY_GAP, PARENT_GAP)
                    if edge.type == "PARENT_OF"
                    else (IDENTITY_GAP,)
                ),
                related,
                location,
            )
        if unresolved_parent or fallback_refs:
            parent_gap = self.require_gap((PARENT_GAP,), related, location)
            if fallback_refs:
                fallback_documented &= parent_gap
        if edge.basis == "inferred" and not (identity_inferred or unresolved_parent):
            codes = (
                (PARENT_GAP, IDENTITY_GAP)
                if edge.type == "PARENT_OF"
                else (IDENTITY_GAP,)
            )
            self.require_gap(codes, related, location)
        if edge.basis == "observed" and (identity_inferred or unresolved_parent):
            self.add(
                "OVERSTATED_EDGE_BASIS",
                location,
                "Observed basis exceeds the available identity or ancestry evidence.",
            )
        if edge.type == "PARENT_OF" and edge.to in self.nodes:
            child = self.nodes[edge.to]
            if (
                child.parent_process_instance_id not in (None, edge.from_)
                or edge.from_ == edge.to
            ):
                self.add(
                    "PARENT_NODE_CONFLICT",
                    location,
                    "Edge contradicts the child node's ancestry.",
                )
        ancestry_backed = (
            valid_refs
            and fallback_documented
            and (
                edge.basis == "inferred" or not (identity_inferred or unresolved_parent)
            )
        )
        return valid_refs, ancestry_backed

    def parent_lifetime_conflict(self, child: str, parent: str) -> bool:
        child_node, parent_node = self.nodes.get(child), self.nodes.get(parent)
        if (
            child_node is None
            or parent_node is None
            or child_node.placeholder
            or parent_node.placeholder
            or {child, parent} & self.conflicted_processes
        ):
            return False
        child_start, _ = process_times(child_node, self.by_process.get(child, []))
        parent_start, parent_end = process_times(
            parent_node, self.by_process.get(parent, [])
        )
        return child_start is not None and (
            (parent_start is not None and child_start < parent_start)
            or (parent_end is not None and child_start > parent_end)
        )

    def parent_contradicted(self, child: str, parent: str) -> bool:
        node = self.nodes.get(parent)
        pid = node.pid if node and not node.placeholder and node.pid > 0 else None
        return any(
            self.definitive_ancestry(event)
            and (
                event.parent_process_instance_id not in (None, parent)
                or pid is not None
                and event.ppid is not None
                and event.ppid > 0
                and event.ppid != pid
            )
            for event in self.by_process.get(child, [])
        )

    def check_lineage(
        self,
        lineage: Lineage,
        event: HostEvent | None,
        ancestor: HostEvent | None,
        published: dict[str, set[str]],
        backed: dict[str, set[str]],
        path: set[str],
    ) -> str | None:
        unknown = "RULE_LINEAGE_UNVERIFIABLE"
        mismatch = "RULE_LINEAGE_MISMATCH"
        if event is None or ancestor is None:
            return unknown
        child, target = event.process_instance_id, ancestor.process_instance_id
        native = self.definitive_ancestry(event) and self.definitive_ancestry(ancestor)
        same = child == target
        if lineage.relation == "same":
            return None if same else mismatch if native else unknown
        if same:
            return None if lineage.include_self else mismatch if native else unknown
        if lineage.relation == "child_of" and self.parent_contradicted(child, target):
            return mismatch

        current = child
        visited = {child}
        native_path = native
        depth = 1 if lineage.relation == "child_of" else lineage.max_depth
        for _ in range(depth or 0):
            claimed = published.get(current, set())
            if claimed and all(
                self.parent_contradicted(current, parent) for parent in claimed
            ):
                return mismatch
            options = backed.get(current, set())
            if len(options) != 1 or len(claimed) != 1:
                return unknown
            parent = next(iter(options))
            if parent in visited:
                return unknown
            if parent == target:
                return None
            native_path &= any(
                ev.parent_process_instance_id == parent and self.definitive_ancestry(ev)
                for ev in self.by_process.get(current, [])
            )
            path.add(parent)
            visited.add(parent)
            current = parent
        # A complete native path reaching the depth limit without the target
        # disproves the bounded claim. An incomplete chain leaves it unproven.
        return mismatch if native_path and depth else unknown

    def parent_identity_established(
        self, identity: str, events: list[HostEvent]
    ) -> bool:
        if identity in self.conflicted_processes:
            return False
        root = identity == self.incident.root_process_instance_id
        for event in events:
            parent_id = event.parent_process_instance_id
            if not parent_id or (root and not self.definitive_ancestry(event)):
                continue
            parent = self.nodes.get(parent_id)
            if parent is not None:
                if (
                    not parent.placeholder
                    and parent_id not in self.conflicted_processes
                ):
                    return True
            elif root and parent_id not in self.ambiguous_node_ids:
                # The incident may omit a parent that the sensor observed.
                return True
        return False

    def audit(self) -> dict[str, object]:
        incident = self.incident
        if incident.root_process_instance_id not in self.nodes:
            self.add(
                "ROOT_PROCESS_MISSING",
                "root_process_instance_id",
                "Root has no unique process node.",
            )
        uncertain_ancestry: set[str] = set()
        for index, node in enumerate(incident.process_nodes):
            location = f"process_nodes/{index}"
            identity = node.process_instance_id
            if node.parent_process_instance_id and not self.local_id(
                node.parent_process_instance_id
            ):
                self.conflicted_processes.add(identity)
                self.add(
                    "FOREIGN_PROCESS_NAMESPACE",
                    location,
                    "Parent namespace conflicts with endpoint.",
                    identity,
                )
            if node.placeholder:
                self.inferred = True
                self.require_gap(
                    (IDENTITY_GAP, PARENT_GAP),
                    {identity}
                    | {ev.event_id for ev in self.by_process.get(identity, [])},
                    location,
                )
            if (
                node.start_time_utc
                and node.end_time_utc
                and utc(node.start_time_utc) > utc(node.end_time_utc)
            ):
                self.add(
                    "REVERSED_PROCESS_LIFETIME",
                    location,
                    "Process ends before it starts.",
                )
            starts = [
                event
                for event in self.by_process.get(identity, [])
                if event.event_type == "process_start"
                and self.definitive_ancestry(event)
            ]
            events = self.by_process.get(identity, [])
            if not self.parent_identity_established(identity, events):
                uncertain_ancestry.add(identity)
                self.require_gap(
                    (PARENT_GAP,),
                    {identity}
                    | {event.event_id for event in events}
                    | {
                        event.parent_process_instance_id
                        for event in events
                        if event.parent_process_instance_id
                    },
                    location,
                )
            for event in starts:
                if (
                    event.parent_process_instance_id
                    and node.parent_process_instance_id
                    not in (None, event.parent_process_instance_id)
                ):
                    self.conflicted_processes.add(identity)
                    self.add(
                        "PARENT_NODE_CONFLICT",
                        location,
                        "Child node disagrees with its process-start event.",
                        event.event_id,
                    )
        for index, item in enumerate(incident.evidence):
            event = item.event
            if inferred_identity(event):
                self.inferred = True
                codes = (
                    (IDENTITY_GAP, PARENT_GAP)
                    if event.attributes.get("identity_resolution") == "placeholder"
                    or event.attributes.get("placeholder") is True
                    else (IDENTITY_GAP,)
                )
                self.require_gap(
                    codes,
                    {event.event_id, event.process_instance_id},
                    f"evidence/{index}",
                )
        valid_edge_refs = 0
        passed_edges = []
        published: dict[str, set[str]] = defaultdict(set)
        backed: dict[str, set[str]] = defaultdict(set)
        for index, edge in enumerate(incident.relationships):
            before = len(self.findings)
            valid_refs, supports_ancestry = self.audit_edge(index, edge)
            valid_edge_refs += valid_refs
            if edge.type == "PARENT_OF":
                published[edge.to].add(edge.from_)
                if supports_ancestry and not self.parent_contradicted(
                    edge.to, edge.from_
                ):
                    backed[edge.to].add(edge.from_)
                if (
                    edge.basis == "inferred"
                    or not supports_ancestry
                    or edge.from_ not in backed[edge.to]
                ):
                    uncertain_ancestry.add(edge.to)
            if len(self.findings) == before:
                passed_edges.append(index)
        connection_ids = set()
        represented: dict[str, int] = defaultdict(int)
        for index, conn in enumerate(incident.connections):
            location = f"connections/{index}"
            if conn.connection_id in connection_ids:
                self.add(
                    "DUPLICATE_CONNECTION_ID",
                    location,
                    "Connection ID is not unique.",
                    conn.connection_id,
                )
            connection_ids.add(conn.connection_id)
            if conn.process_instance_id not in self.nodes:
                self.add(
                    "CONNECTION_PROCESS_MISSING",
                    location,
                    "Connection has no unique process node.",
                )
            elif not self.connection_within_lifetime(conn):
                self.add(
                    "CONNECTION_PROCESS_LIFETIME_CONFLICT",
                    location,
                    "Connection first appeared outside the reported process lifetime.",
                )
            if conn.last_seen_utc and utc(conn.last_seen_utc) < utc(
                conn.first_seen_utc
            ):
                self.add(
                    "REVERSED_CONNECTION_LIFETIME",
                    location,
                    "Connection ends before it starts.",
                )
            self.check_refs(
                conn.evidence_event_ids,
                location,
                partial(self.connection_support, conn),
                "IRRELEVANT_CONNECTION_EVIDENCE",
            )
            for identity in set(conn.evidence_event_ids):
                event = self.event(identity)
                if event and self.connection_support(conn, event):
                    represented[identity] += 1
        for identity, item in self.items.items():
            if (
                item.event.event_type != "network_connect"
                or self.event(identity) is None
            ):
                continue
            if represented[identity] == 0:
                self.add(
                    "MISSING_SUPPORTED_HOST_CONNECTION",
                    "connections",
                    "No host connection agrees with this network event.",
                    identity,
                )
            elif represented[identity] > 1:
                self.add(
                    "DUPLICATE_HOST_CONNECTION_EVENT",
                    "connections",
                    "Several host connections represent the same network event.",
                    identity,
                )
        matched_path: set[str] = set()
        required_lineage_unproven = False
        witness_checks = []
        for index, rule in enumerate(incident.rule_matches):
            location = f"rule_matches/{index}/bindings"
            types = rule_steps().get((rule.rule_id, rule.rule_version))
            is_threshold = rule.rule_id == SINGLE_PROCESS_SCENARIOS["L3"]
            if rule.rule_id in SINGLE_PROCESS_SCENARIOS.values():
                witnesses, detail = self.single_process_witnesses(rule)
                witness_checks.append(
                    {
                        "rule_match_index": index,
                        "rule_id": rule.rule_id,
                        "rule_version": rule.rule_version,
                        "status": "VERIFIED" if witnesses else "UNVERIFIED",
                        "detail": detail,
                    }
                )
                if not witnesses:
                    self.add("RULE_WITNESSES_UNVERIFIED", location, detail)
                matched_path.update(event.process_instance_id for event in witnesses)
            if not types and not is_threshold:
                self.add(
                    "RULE_STEP_UNVERIFIABLE",
                    location,
                    "No sequence-step metadata available for this rule version.",
                )
            elif types:
                for missing in sorted(types.keys() - rule.bindings.keys()):
                    self.add(
                        "MISSING_RULE_BINDING",
                        location,
                        "Declared step lacks a binding.",
                        missing,
                    )
            for name, ref in rule.bindings.items():
                event = self.event(ref)
                if types and name not in types:
                    self.add(
                        "RULE_STEP_UNVERIFIABLE",
                        location,
                        "Rule version or binding step unavailable.",
                        ref,
                    )
                elif types and event and event.event_type != types[name].event_type:
                    self.add(
                        "RULE_STEP_TYPE_MISMATCH",
                        location,
                        "Bound event type contradicts the declared step.",
                        ref,
                    )
                elif types and event and incident.os == "linux":
                    step = types[name]
                    for predicate in step.where:
                        agrees = check_predicate(predicate, event)
                        if agrees is not True:
                            self.add(
                                (
                                    "RULE_PREDICATE_MISMATCH"
                                    if agrees is False
                                    else "RULE_STEP_UNVERIFIABLE"
                                ),
                                location,
                                f"Cannot confirm {name} predicate on {predicate.field}.",
                                ref,
                            )
            for name, step in (types or {}).items():
                ref = rule.bindings.get(name)
                event = self.event(ref) if ref else None
                if event is not None:
                    matched_path.add(event.process_instance_id)
                if step.lineage is None:
                    continue
                ancestor_ref = rule.bindings.get(step.lineage.of)
                ancestor = self.event(ancestor_ref) if ancestor_ref else None
                if (
                    ancestor
                    and ancestor.event_type != types[step.lineage.of].event_type
                ):
                    ancestor = None
                if event and event.event_type != step.event_type:
                    event = None
                # A disputed child cannot verify a chain, but its indexed
                # native observations may still refute a published link.
                if event is None and ref in self.items:
                    indexed = self.items[ref].event
                    if (
                        indexed.event_type == step.event_type
                        and published.get(indexed.process_instance_id)
                        and all(
                            self.parent_contradicted(
                                indexed.process_instance_id, parent
                            )
                            for parent in published[indexed.process_instance_id]
                        )
                    ):
                        event = indexed
                finding = self.check_lineage(
                    step.lineage, event, ancestor, published, backed, matched_path
                )
                if finding:
                    self.add(
                        finding,
                        location,
                        f"Published evidence does not establish {name} {step.lineage.relation} {step.lineage.of}.",
                        ref or name,
                    )
                    if step.lineage.relation != "same":
                        required_lineage_unproven = True
            self.check_refs(
                list(dict.fromkeys(rule.bindings.values())),
                location,
                lambda _: True,
                "IRRELEVANT_RULE_BINDING",
            )
            for identity in sorted(set(rule.bindings.values())):
                event = self.event(identity)
                if event is None:
                    continue
                if self.items[identity].role != "matched":
                    self.add(
                        "INVALID_RULE_BINDING_ROLE",
                        location,
                        "Bound evidence must have the matched role.",
                        identity,
                    )
                if utc(event.timestamp_utc) > utc(rule.matched_at_utc):
                    self.add(
                        "RULE_BINDING_AFTER_MATCH",
                        location,
                        "Bound event is later than the reported rule match.",
                        identity,
                    )
        for identity, item in self.items.items():
            if item.role == "matched" and not any(
                identity in rule.bindings.values() for rule in incident.rule_matches
            ):
                self.add(
                    "UNBOUND_MATCHED_EVIDENCE",
                    "evidence",
                    "Evidence with the matched role has no rule binding.",
                    identity,
                )
        # Required ancestry uses only published, evidence-backed links.
        # Any other omitted parent on the matched path is a medium-confidence
        # concern. The root's own parent is outside that path.
        for identity in sorted(matched_path - {incident.root_process_instance_id}):
            if not backed.get(identity):
                uncertain_ancestry.add(identity)
                self.require_gap(
                    (PARENT_GAP,),
                    {identity}
                    | {ev.event_id for ev in self.by_process.get(identity, [])}
                    | published.get(identity, set()),
                    "rule_matches",
                )
        if required_lineage_unproven and incident.confidence != "low":
            self.add(
                "OVERSTATED_CONFIDENCE",
                "confidence",
                "Unproven required ancestry requires low confidence.",
            )
        elif incident.confidence == "high" and (
            self.inferred
            or (matched_path - {incident.root_process_instance_id}) & uncertain_ancestry
        ):
            self.add(
                "OVERSTATED_CONFIDENCE",
                "confidence",
                "Uncertain identity or ancestry requires at most medium confidence.",
            )
        if (
            incident.os == "windows"
            and any(
                item.event.event_type == "file_access" for item in incident.evidence
            )
            and not any(
                gap.code == "FILE_READ_NOT_OBSERVABLE_ON_WINDOWS"
                for gap in incident.gaps
            )
        ):
            self.add(
                "MISSING_UNCERTAINTY_GAP",
                "gaps",
                "Windows file evidence requires FILE_READ_NOT_OBSERVABLE_ON_WINDOWS.",
            )
        return {
            "status": "ISSUES_FOUND" if self.findings else "PASS",
            "replayed_evidence_ids": sorted(self.replayed_evidence_ids),
            "full_rule_match_verification": "UNVERIFIED",
            **({"published_rule_witnesses": witness_checks} if witness_checks else {}),
            "relationships_audited": len(incident.relationships),
            "relationships_with_valid_references": valid_edge_refs,
            "passed_relationship_indices": passed_edges,
            "findings": self.findings,
        }
