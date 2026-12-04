"""Associate runs and compare incident claims with independent observations."""

from collections import Counter, defaultdict
from datetime import datetime, timedelta
from typing import Any

from nexus_contracts import HostEvent, ProcessNode, Relationship
from nexus_contracts.models import RuleMatch

from .evidence import (
    NETWORK_FIELDS,
    Evidence,
    check_predicate,
    inferred_identity,
    network_tuple,
    process_times,
    rule_steps,
    target_tuple,
)
from .links import first_anchoring_version, version_anchor_changes
from .inputs import (
    SINGLE_PROCESS_SCENARIOS,
    Connection,
    File,
    Process,
    Run,
    Version,
    utc,
)

CORRECT = "VERIFIED_CORRECT"
INCORRECT = "VERIFIED_INCORRECT"
UNVERIFIABLE = "UNVERIFIABLE"
EVALUATED_TYPES = {"PARENT_OF", "ACCESSED_FILE", "CONNECTED_TO"}
INTERPRETER_LEAD = timedelta(seconds=1)
LIMITATIONS = [
    "Manifest observations cover scenario activity. Unrecorded activity outside those observations remains unverifiable.",
    "Connection fields must come from socket observations. The planned target and incident telemetry cannot fill gaps in ground truth.",
    "A missing incident association leaves detection status unknown.",
    "The report evaluates endpoint reconstruction and evidence integrity per run. Repeated lab measurements and summary statistics require genuine runs.",
]


def wait_end(process: Process) -> datetime | None:
    if process.end_utc and (
        process.wait_status is not None or process.returncode is not None
    ):
        return utc(process.end_utc)
    return None


def timing(
    run: Run,
    expected: Process,
    start: datetime | None,
    end: datetime | None,
    events: list[HostEvent],
) -> str:
    lo, hi = run.manifest.bounds(expected)
    observed = utc(expected.observed_at_utc) if expected.observed_at_utc else None
    termination = wait_end(expected)
    if termination and (
        (end and end > termination)
        or any(
            utc(event.timestamp_utc) > termination and not inferred_identity(event)
            for event in events
        )
    ):
        return "conflict"
    if start and end and start > end:
        return "conflict"
    if observed is not None:
        if (start and start > observed) or (end and end < observed):
            return "conflict"
        recent_start = start is not None and observed - start <= INTERPRETER_LEAD
        contemporary_event = any(
            observed <= utc(ev.timestamp_utc) <= hi and not inferred_identity(ev)
            for ev in events
        )
        return (
            "supported"
            if recent_start or contemporary_event or (start and end)
            else "unknown"
        )
    if (end and end < lo) or (start and not lo <= start <= hi):
        return "conflict"
    if start or any(
        lo <= utc(ev.timestamp_utc) <= hi and not inferred_identity(ev) for ev in events
    ):
        return "supported"
    return "unknown"


def run_supported(run: Run, evidence: Evidence) -> bool:
    return bool(rule_anchors(run, evidence))


def rule_anchors(run: Run, evidence: Evidence) -> set[int]:
    """Indexes of the incident's rule matches that each associate the run."""
    incident = evidence.incident
    manifest = run.manifest
    if incident.os != "linux" or manifest.endpoint_id != incident.endpoint_id:
        return set()
    assignments = {
        row["manifest_step"]: row["process_instance_id"]
        for row in match_processes(run, evidence)
        if row["classification"] == "VERIFIED"
    }
    scenario_rule = SINGLE_PROCESS_SCENARIOS.get(manifest.scenario)
    if scenario_rule is not None:
        return {
            position
            for position, rule in enumerate(incident.rule_matches)
            if rule.rule_id == scenario_rule
            and single_process_run_supported(run, evidence, assignments, rule)
        }
    return {
        position
        for position, rule in enumerate(incident.rule_matches)
        if sequence_rule_supported(run, evidence, assignments, rule)
    }


def sequence_rule_supported(
    run: Run, evidence: Evidence, assignments: dict[int, str], rule: RuleMatch
) -> bool:
    manifest = run.manifest
    anchors = []
    steps = rule_steps().get((rule.rule_id, rule.rule_version), {})
    for name, ref in rule.bindings.items():
        item = evidence.items.get(ref)
        if not item or item.role != "matched":
            continue
        event = item.event
        if (
            inferred_identity(event)
            or name not in steps
            or event.event_type != steps[name].event_type
            or utc(event.timestamp_utc) > utc(rule.matched_at_utc)
            or any(
                check_predicate(predicate, event) is not True
                for predicate in steps[name].where
            )
            or event.process_instance_id in evidence.conflicted_processes
        ):
            continue
        for index, expected in run.processes.items():
            if assignments.get(index) != event.process_instance_id:
                continue
            if event.pid != expected.pid or event.binary not in expected.binaries:
                continue
            lo, hi = manifest.bounds(expected)
            moment = utc(event.timestamp_utc)
            lead = timedelta()
            if expected.observed_at_utc:
                lo = utc(expected.observed_at_utc)
                if event.event_type == "process_start":
                    lead = INTERPRETER_LEAD
            start = (
                utc(event.process_start_time_utc)
                if event.process_start_time_utc
                else None
            )
            if (
                lo - moment <= lead
                and moment <= hi
                and timing(run, expected, start, None, [event]) == "supported"
            ):
                anchors.append((index, event))
    # Three distinct, uniquely timed bindings can associate a run even
    # when the incident's claims about their relationships are wrong.
    if len({index for index, _ in anchors}) >= 3:
        return True
    for child, event in anchors:
        parent_pid = run.processes[child].parent_pid
        if not parent_pid or (
            event.ppid is not None and event.ppid > 0 and event.ppid != parent_pid
        ):
            continue
        for other, anchor in anchors:
            if (
                child == other
                or event.process_instance_id == anchor.process_instance_id
            ):
                continue
            if run.parent_observations(child) == [other] and (
                event.parent_process_instance_id == anchor.process_instance_id
                or (
                    event.parent_process_instance_id is None
                    and event.ppid == anchor.pid
                )
            ):
                return True
            parents = run.parent_observations(child)
            if len(parents) != 1 or parents != run.parent_observations(other):
                continue
            shared = assignments.get(parents[0])
            if (
                not shared
                or event.parent_process_instance_id not in (None, shared)
                or anchor.parent_process_instance_id not in (None, shared)
            ):
                continue
            if (
                event.parent_process_instance_id
                == anchor.parent_process_instance_id
                == shared
                or event.ppid == anchor.ppid == parent_pid
            ):
                return True
    return False


def single_process_run_supported(
    run: Run, evidence: Evidence, assignments: dict[int, str], rule: RuleMatch
) -> bool:
    witnesses, _ = evidence.single_process_witnesses(rule)
    if not witnesses:
        return False
    owner = next(
        (
            index
            for index, identity in assignments.items()
            if identity == witnesses[0].process_instance_id
        ),
        None,
    )
    if owner is None:
        return False
    process = run.processes[owner]
    lo, hi = run.manifest.bounds(process)
    earliest_start = utc(process.start_utc) if process.start_utc else None
    if process.observed_at_utc:
        lo = utc(process.observed_at_utc)
    end = wait_end(process)
    if end is not None:
        hi = min(hi, end)
    corroborated: dict[int, int] = {}
    for event in witnesses:
        moment = utc(event.timestamp_utc)
        if event.event_type == "process_start":
            if (
                inferred_identity(event)
                or moment > lo
                or (earliest_start is not None and moment < earliest_start)
            ):
                return False
            continue
        if not lo <= moment <= hi:
            return False
        if inferred_identity(event) or event.network is None:
            continue
        observed = network_tuple(event.network)
        candidates = [
            index
            for index in timed_steps(run, owner, Connection, [moment])
            if None not in observed.values()
            and all(
                getattr(run.manifest.steps[index], field) == value
                and value not in (0, "0.0.0.0", "::")
                for field, value in observed.items()
            )
        ]
        if len(candidates) == 1:
            index = candidates[0]
            corroborated[index] = event.network.dst_port
    if run.manifest.scenario == "L2":
        return bool(corroborated)
    # A threshold proof is necessary, but one coincidental tuple is not enough
    # to link it to this run. Require distinct independently observed ports.
    return len(set(corroborated.values())) >= 2


def match_processes(run: Run, evidence: Evidence) -> list[dict[str, Any]]:
    nodes = evidence.incident.process_nodes
    id_counts = Counter(node.process_instance_id for node in nodes)
    possible: dict[int, list[tuple[ProcessNode, str, set[int]]]] = defaultdict(list)
    time_conflicts: dict[int, list[str]] = defaultdict(list)
    late_observed_starts: dict[int, str] = {}
    for index, expected in run.processes.items():
        binaries = run.manifest.observed_binaries(expected)
        for node in nodes:
            identity = node.process_instance_id
            if (
                not evidence.local_id(identity)
                or node.pid != expected.pid
                or node.binary not in binaries
            ):
                continue
            events = evidence.by_process.get(identity, [])
            start, end = process_times(node, events)
            support = timing(run, expected, start, end, events)
            if (
                run.manifest.scenario in SINGLE_PROCESS_SCENARIOS
                and expected.start_utc
                and start is not None
                and start < utc(expected.start_utc)
            ):
                support = "conflict"
            if support == "conflict":
                time_conflicts[index].append(identity)
                if (
                    expected.observed_at_utc
                    and start
                    and start > utc(expected.observed_at_utc)
                ):
                    late_observed_starts[index] = identity
                continue
            ppids = {
                ev.ppid
                for ev in events
                if ev.ppid is not None
                and ev.ppid > 0
                and evidence.definitive_ancestry(ev)
            }
            parent_ids = {
                event.parent_process_instance_id
                for event in events
                if evidence.definitive_ancestry(event)
            }
            if not node.placeholder:
                parent_ids.add(node.parent_process_instance_id)
            for parent_id in parent_ids:
                parent = evidence.nodes.get(parent_id)
                if (
                    parent
                    and parent.pid > 0
                    and not parent.placeholder
                    and parent_id not in evidence.conflicted_processes
                ):
                    ppids.add(parent.pid)
            possible[index].append((node, support, ppids))
        # Use raw process-start PPID as a discriminator, independently of incident edges.
        # A unique timed process can still have incorrect reconstructed ancestry.
        if len(possible[index]) > 1 and expected.parent_pid:
            consistent = [
                row
                for row in possible[index]
                if not row[2] or row[2] == {expected.parent_pid}
            ]
            if any(row[2] == {expected.parent_pid} for row in consistent):
                possible[index] = consistent

    usage = Counter(
        identity
        for candidates in possible.values()
        for identity in {row[0].process_instance_id for row in candidates}
    )
    # A unique candidate whose start contradicts a direct running observation
    # has an unreliable start clock. An expired or out-of-window instance may
    # be a different execution with the same PID, so keep its ancestry conflict.
    disputed_parent_clocks = {
        identity
        for index, identity in late_observed_starts.items()
        if time_conflicts[index] == [identity] and not possible[index]
    } - usage.keys()
    results = []
    for index in run.processes:
        candidates = possible[index]
        ids = sorted({row[0].process_instance_id for row in candidates})
        row = process_ref(run, index) | {"candidate_process_instance_ids": ids}
        if not ids and time_conflicts[index]:
            row.update(
                classification="UNVERIFIABLE",
                reason_code="MANIFEST_LIFETIME_CONFLICT",
                reason="Reported lifetime contradicts the independent observation bounds.",
                candidate_process_instance_ids=sorted(set(time_conflicts[index])),
            )
        elif not ids:
            row.update(
                classification="MISSING",
                reason="No node with the expected PID, exact executable and compatible timing.",
            )
        elif len(candidates) != 1 or id_counts[ids[0]] != 1 or usage[ids[0]] != 1:
            row.update(
                classification="AMBIGUOUS",
                reason="Candidate identity cannot be assigned uniquely to one observation.",
            )
        elif (
            evidence.parent_lifetime_conflicts.get(ids[0], set())
            - disputed_parent_clocks
        ):
            row.update(
                classification="UNVERIFIABLE",
                reason_code="PARENT_PROCESS_LIFETIME_CONFLICT",
                reason="The reported parent instance could not have been alive at child start.",
            )
        elif (
            candidates[0][0].placeholder
            or ids[0] in evidence.conflicted_processes
            or candidates[0][1] == "unknown"
            or len(candidates[0][2]) > 1
        ):
            row.update(
                classification="UNVERIFIABLE",
                reason="Candidate is a placeholder, lacks positive timing, or has conflicting ancestry observations.",
            )
        else:
            row.update(
                classification="VERIFIED",
                process_instance_id=ids[0],
                reason="Unique PID and exact executable with compatible positive timing.",
            )
            expected_ppid = run.processes[index].parent_pid
            if expected_ppid and candidates[0][2] - {expected_ppid}:
                row["parent_pid_conflict"] = True
        results.append(row)
    return results


def root_result(
    run: Run, evidence: Evidence, matched: dict[int, str]
) -> dict[str, object]:
    actual = evidence.incident.root_process_instance_id
    expected = matched.get(run.root) if run.root is not None else None
    result: dict[str, object] = {"reported_process_instance_id": actual}
    if run.root is not None:
        result["manifest_step"] = run.root
    if expected is None:
        return result | {
            "classification": "UNVERIFIABLE",
            "reason": (
                "The independent manifest does not establish an expected incident root."
                if run.manifest.root_pid is None
                else "No uniquely verified process for the manifest root."
            ),
        }
    return result | {
        "classification": "CORRECT" if actual == expected else "INCORRECT",
        "reason": "Compared the reported root with the uniquely verified manifest root.",
        "expected_process_instance_id": expected,
    }


def verdict(classification: str, reason: str, steps: list[int]) -> dict[str, Any]:
    return {"classification": classification, "reason": reason, "manifest_steps": steps}


def compare_parent(
    edge: Relationship, run: Run, reverse: dict[str, int], evidence: Evidence
) -> dict[str, Any]:
    parent, child = reverse.get(edge.from_), reverse.get(edge.to)
    if child is None:
        return verdict(
            UNVERIFIABLE, "Child process was not independently identified.", []
        )
    expected = run.processes[child].parent_pid
    if expected and parent is None:
        # An external parent's PID can be established by the child's native
        # start observation naming that exact instance. A bare edge ID cannot.
        observed_ppids = {
            ev.ppid
            for ev in evidence.by_process.get(edge.to, [])
            if ev.event_type == "process_start"
            and evidence.definitive_ancestry(ev)
            and ev.parent_process_instance_id == edge.from_
            and ev.ppid is not None
            and ev.ppid > 0
        }
        if len(observed_ppids) == 1 and expected not in observed_ppids:
            return verdict(
                INCORRECT, "The reported parent has the wrong observed PID.", [child]
            )
    if parent is None or not expected:
        return verdict(
            UNVERIFIABLE,
            "Manifest parent PID or reported parent process identity is unavailable.",
            [child],
        )
    if run.processes[parent].pid != expected or parent == child:
        return verdict(
            INCORRECT,
            "The independently identified parent has the wrong PID or is the child itself.",
            [parent, child],
        )
    options = run.parent_observations(child)
    if parent not in options:
        return verdict(
            INCORRECT,
            "The reported parent is a different lifetime of the expected PID.",
            [parent, child],
        )
    if len(options) > 1:
        return verdict(
            UNVERIFIABLE,
            "Multiple observed lifetimes could be the expected parent PID.",
            [parent, child],
        )
    return verdict(
        CORRECT,
        "Both process identities and the child's recorded parent PID agree.",
        [parent, child],
    )


def timed_steps(
    run: Run, owner: int, kind: type[File] | type[Connection], times: list[datetime]
) -> list[int]:
    return [
        index
        for index, linked in run.activity_owners.items()
        if linked == owner
        and isinstance(run.manifest.steps[index], kind)
        and (
            kind is not Connection
            or run.manifest.scenario not in SINGLE_PROCESS_SCENARIOS
            or (
                run.manifest.steps[index].start_utc is not None
                and run.manifest.steps[index].end_utc is not None
            )
        )
        and all(
            run.manifest.bounds(run.manifest.steps[index])[0]
            <= time
            <= run.manifest.bounds(run.manifest.steps[index])[1]
            for time in times
        )
    ]


def compare_file(
    edge: Relationship,
    run: Run,
    owner: int,
    events: list[HostEvent],
) -> dict[str, Any]:
    if not edge.to.startswith("file:") or edge.to == "file:":
        return verdict(UNVERIFIABLE, "File target is malformed.", [])
    if not events:
        return verdict(
            UNVERIFIABLE,
            "No usable file event locates the reported access in time.",
            [],
        )
    observed = {
        index
        for event in events
        if event.file is not None
        for index in timed_steps(run, owner, File, [utc(event.timestamp_utc)])
        if event.file.path == run.manifest.steps[index].path
        and event.file.operation == run.manifest.steps[index].operation
    }
    if len(observed) != 1:
        return verdict(
            UNVERIFIABLE,
            "References do not identify a unique recorded file occurrence.",
            sorted(observed),
        )
    index = next(iter(observed))
    if edge.to[5:] != run.manifest.steps[index].path:
        return verdict(
            INCORRECT,
            "Edge path differs from the identifiable recorded file occurrence.",
            [index],
        )
    return verdict(
        CORRECT,
        "The independent process, access window, path and operation agree.",
        [index],
    )


def compare_network(
    edge: Relationship,
    run: Run,
    owner: int,
    events: list[HostEvent],
    evidence: Evidence,
) -> dict[str, Any]:
    target = target_tuple(edge.to)
    if target is None:
        return verdict(UNVERIFIABLE, "Network target is malformed.", [])
    usable_ids = {event.event_id for event in events}
    linked = [
        conn
        for conn in evidence.incident.connections
        if conn.process_instance_id == edge.from_
        and not usable_ids.isdisjoint(conn.evidence_event_ids)
    ]
    if len(linked) > 1 or len(events) > 1:
        return verdict(
            UNVERIFIABLE, "Multiple connection or event claims share this edge.", []
        )
    if any(
        not evidence.within_process_lifetime(
            event.process_instance_id, utc(event.timestamp_utc)
        )
        for event in events
    ):
        return verdict(
            UNVERIFIABLE,
            "The network event occurred outside the source process's recorded lifetime.",
            [],
        )
    if linked and not evidence.connection_within_lifetime(linked[0]):
        return verdict(
            UNVERIFIABLE,
            "The linked connection first appeared outside the reported process lifetime.",
            [],
        )
    times = [utc(ev.timestamp_utc) for ev in events]
    if linked:
        times.append(utc(linked[0].first_seen_utc))
    if not times:
        return verdict(
            UNVERIFIABLE,
            "No usable network event locates the reported connection in time.",
            [],
        )
    termination = wait_end(run.processes[owner])
    if termination and any(moment > termination for moment in times):
        return verdict(
            UNVERIFIABLE,
            "Reported network timing exceeds the source process's recorded wait bound.",
            [],
        )
    if linked and utc(linked[0].first_seen_utc) != utc(events[0].timestamp_utc):
        return verdict(
            UNVERIFIABLE,
            "The usable network event and linked connection disagree on first-seen time.",
            [],
        )
    candidates = timed_steps(run, owner, Connection, times)
    if not candidates:
        return verdict(
            UNVERIFIABLE, "No socket observation for this process and time.", []
        )
    claims = [network_tuple(ev.network) for ev in events if ev.network is not None]
    claims += [network_tuple(conn) for conn in linked]
    compatible: list[tuple[int, list[str]]] = []
    differing: set[str] = set()
    for index in candidates:
        observed = run.manifest.steps[index]
        present = {field: getattr(observed, field) for field in NETWORK_FIELDS}
        missing = [field for field, value in present.items() if value is None]
        conflicts = set()
        for field, expected in present.items():
            values = {claim[field] for claim in claims}
            unknown = {None, 0} if field.endswith("_port") else {None, "0.0.0.0", "::"}
            known = values - unknown
            if (not values or values & unknown) and field not in missing:
                missing.append(field)
            if expected is not None and known - {expected}:
                conflicts.add(field)
        remote = "src" if observed.direction == "inbound" else "dst"
        if observed.direction:
            for field, actual in (
                (f"{remote}_ip", target[0]),
                (f"{remote}_port", target[1]),
            ):
                if present[field] is not None and present[field] != actual:
                    conflicts.add(field)
        if observed.protocol is not None and observed.protocol != target[2]:
            conflicts.add("protocol")
        if conflicts:
            differing.update(conflicts)
        else:
            compatible.append((index, missing))
    if not compatible:
        if not any(
            all(
                getattr(run.manifest.steps[index], field) in (None, claim[field])
                for field in NETWORK_FIELDS
            )
            for index in candidates
            for claim in claims
        ):
            return verdict(
                UNVERIFIABLE,
                "No independent socket observation identifies this occurrence.",
                [],
            )
        return verdict(
            INCORRECT,
            f"Socket observations contradict reported fields: {', '.join(sorted(differing))}.",
            candidates,
        )
    if len(compatible) > 1:
        return verdict(
            UNVERIFIABLE,
            "Several socket observations are compatible with the claim.",
            [index for index, _ in compatible],
        )
    index, missing = compatible[0]
    if missing:
        return verdict(
            UNVERIFIABLE,
            f"Socket comparison lacks independent or reported fields: {', '.join(sorted(missing))}.",
            [index],
        )
    return verdict(
        CORRECT,
        "The independent process, socket window, full tuple and direction agree.",
        [index],
    )


def compare_edges(
    run: Run, evidence: Evidence, matched: dict[int, str]
) -> list[dict[str, Any]]:
    reverse = {identity: index for index, identity in matched.items()}
    rows = []
    for index, edge in enumerate(evidence.incident.relationships):
        if edge.type not in EVALUATED_TYPES:
            continue
        owner = reverse.get(edge.from_)
        if edge.type == "PARENT_OF":
            result = compare_parent(edge, run, reverse, evidence)
        elif owner is None:
            result = verdict(
                UNVERIFIABLE, "Source process was not independently identified.", []
            )
        else:
            kind = "file_access" if edge.type == "ACCESSED_FILE" else "network_connect"
            events = {
                ref: event
                for ref in edge.evidence_event_ids
                if (event := evidence.event(ref)) is not None
                and event.process_instance_id == edge.from_
                and event.event_type == kind
            }
            if kind == "file_access":
                result = compare_file(edge, run, owner, list(events.values()))
            else:
                result = compare_network(
                    edge, run, owner, list(events.values()), evidence
                )
        rows.append(
            {
                "relationship_index": index,
                "type": edge.type,
                "from": edge.from_,
                "to": edge.to,
                "basis": edge.basis,
                "evidence_event_ids": edge.evidence_event_ids,
            }
            | result
        )
    return rows


def fraction(numerator: int, denominator: int) -> dict[str, int | float | None]:
    return {
        "numerator": numerator,
        "denominator": denominator,
        "value": numerator / denominator if denominator else None,
    }


def precision(edges: list[dict[str, Any]]) -> dict[str, Any]:
    seen = {}
    for edge in edges:
        occurrence = (
            tuple(edge["manifest_steps"])
            if edge["classification"] == CORRECT
            else tuple(sorted(set(edge["evidence_event_ids"])))
        )
        key = (
            edge["type"],
            edge["from"],
            (
                (target_tuple(edge["to"]) or edge["to"])
                if edge["type"] == "CONNECTED_TO"
                else edge["to"]
            ),
            edge["classification"],
            occurrence,
        )
        if edge["classification"] == CORRECT:
            key = (edge["type"], occurrence)
        elif edge["type"] == "PARENT_OF":
            key = key[:4]
        if key in seen:
            edge["duplicate_of"] = seen[key]
        else:
            seen[key] = edge["relationship_index"]
    edges = [edge for edge in edges if "duplicate_of" not in edge]
    counts = Counter(edge["classification"] for edge in edges)
    return bounded(counts, len(edges)) | {
        "reason": (
            "No reported edges of the evaluated types."
            if not edges
            else (
                "Some edges lack sufficient independent comparison data."
                if counts[UNVERIFIABLE]
                else "All reported edges of the evaluated types were independently classified."
            )
        ),
    }


def bounded(counts: Counter[str], total: int) -> dict[str, Any]:
    """Precision with today's rule: null value and a lower bound if any unverifiable."""
    value = fraction(counts[CORRECT], total)
    bound = None
    if counts[UNVERIFIABLE]:
        if counts[CORRECT] or counts[INCORRECT]:
            bound = value["value"]
        value["value"] = None
    return value | {
        "lower_bound": bound,
        "incorrect": counts[INCORRECT],
        "unverifiable": counts[UNVERIFIABLE],
    }


def anchor_processes(evidence: Evidence, positions: set[int]) -> set[str]:
    rules = evidence.incident.rule_matches
    return {
        item.event.process_instance_id
        for position in positions
        for ref in rules[position].bindings.values()
        if (item := evidence.items.get(ref)) is not None
    }


def shared_edges(
    index: int, group: list[int], edges_by_run: dict[int, list[dict[str, Any]]], runs: list[Run]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
    """Design §5: drop an edge from run A only if it is UNVERIFIABLE against A and
    VERIFIED_CORRECT against another supplied run sharing the incident."""
    by_other = {
        other: {row["relationship_index"]: row for row in edges_by_run[other]}
        for other in group
        if other != index
    }
    kept, excluded, differ = [], [], False
    for row in edges_by_run[index]:
        justified = [
            {
                "manifest": runs[other].source,
                "classification": CORRECT,
                "manifest_steps": match["manifest_steps"],
            }
            for other, rows in by_other.items()
            if (match := rows.get(row["relationship_index"])) is not None
            and match["classification"] == CORRECT
        ]
        if row["classification"] == UNVERIFIABLE and justified:
            excluded.append(
                {
                    key: row[key]
                    for key in ("relationship_index", "type", "from", "to", "classification")
                }
                | {"justified_by": justified}
            )
            continue
        if row["classification"] == INCORRECT and justified:
            differ = True
        kept.append(row)
    return kept, excluded, differ


def shared_incident_precision(
    group: list[int], edges_by_run: dict[int, list[dict[str, Any]]]
) -> dict[str, Any]:
    """Each edge of the shared incident once: incorrect against any run wins, then correct."""
    verdicts: dict[int, set[str]] = defaultdict(set)
    for index in group:
        for row in edges_by_run[index]:
            verdicts[row["relationship_index"]].add(row["classification"])
    counts = Counter(
        INCORRECT if INCORRECT in seen else CORRECT if CORRECT in seen else UNVERIFIABLE
        for seen in verdicts.values()
    )
    return bounded(counts, len(verdicts))


def unverified_relationships(
    run: Run, edges: list[dict[str, Any]]
) -> list[dict[str, object]]:
    correct = {
        tuple(edge["manifest_steps"])
        for edge in edges
        if edge["classification"] == CORRECT
    }
    reported = {
        (edge["type"], index)
        for edge in edges
        for index in (
            edge["manifest_steps"][-1:]
            if edge["type"] == "PARENT_OF"
            else edge["manifest_steps"]
        )
    }
    parents = [
        (child, options[0])
        for child in run.processes
        if len(options := run.parent_observations(child)) == 1
    ]
    missing = [
        {
            "type": "PARENT_OF",
            "manifest_steps": [parent, child],
            "classification": (
                "UNVERIFIED"
                if ("PARENT_OF", child) in reported
                else "NO_CORRESPONDING_REPORTED_EDGE"
            ),
        }
        for child, parent in parents
        if (parent, child) not in correct
    ]
    for index in run.activity_owners:
        if (index,) not in correct:
            kind = (
                "ACCESSED_FILE"
                if isinstance(run.manifest.steps[index], File)
                else "CONNECTED_TO"
            )
            missing.append(
                {
                    "type": kind,
                    "manifest_steps": [index],
                    "classification": (
                        "UNVERIFIED"
                        if (kind, index) in reported
                        else "NO_CORRESPONDING_REPORTED_EDGE"
                    ),
                }
            )
    return missing


def version_ref(version: Version) -> dict[str, object]:
    return {
        "incident_id": version.incident.incident_id,
        "version": version.incident.incident_version,
        "input_indices": version.input_indices,
    }


def process_ref(run: Run, index: int) -> dict[str, Any]:
    process = run.processes[index]
    result = {"manifest_step": index, "pid": process.pid, "binary": process.binary}
    if process.parent_pid is not None:
        result["parent_pid"] = process.parent_pid
    return result


def manifest_observation_gaps(run: Run) -> list[dict[str, Any]]:
    gaps = []
    for index, step in enumerate(run.manifest.steps):
        fields = (
            (*NETWORK_FIELDS, "start_utc", "end_utc")
            if isinstance(step, Connection)
            else ("binary",) if isinstance(step, Process) else ()
        )
        missing = [
            field
            for field in fields
            if getattr(step, field) in (None, 0, "0.0.0.0", "::")
        ]
        if missing:
            gaps.append({"manifest_step": index, "missing_fields": missing})
    return gaps


def evaluate(
    runs: list[Run],
    groups: dict[str, list[Version]],
    source: dict[str, str],
    provenance: str,
) -> dict[str, Any]:
    rule_steps()
    evidence_by_identity = {
        (key, version.incident.incident_version): Evidence(version.incident)
        for key, versions in groups.items()
        for version in versions
    }
    audits = {key: evidence.audit() for key, evidence in evidence_by_identity.items()}
    anchors_by_identity = {
        identity: {
            index: positions
            for index, run in enumerate(runs)
            if (positions := rule_anchors(run, evidence))
        }
        for identity, evidence in evidence_by_identity.items()
    }

    def per_version(key: str) -> list[Any]:
        return [(key, version.incident.incident_version) for version in groups[key]]

    associations: dict[str, set[int]] = {
        key: {index for identity in per_version(key) for index in anchors_by_identity[identity]}
        for key in groups
    }
    version_changes = {
        key: version_anchor_changes(
            groups[key], [anchors_by_identity[identity] for identity in per_version(key)]
        )
        for key in groups
    }
    # Association (design §3): one incident ID, stable across its versions, whose
    # latest version anchors the run through rule matches no other run shares.
    selected_by_run: dict[int, tuple[str, int]] = {}
    reasons: dict[int, list[str]] = defaultdict(list)
    for index in range(len(runs)):
        candidates = [key for key, matches in associations.items() if index in matches]
        if any(version_changes[key] for key in candidates):
            reasons[index].append("VERSION_ANCHORS_CHANGED")
        if len(candidates) != 1 or version_changes[candidates[0]]:
            continue
        key = candidates[0]
        identity = per_version(key)[-1]
        latest = anchors_by_identity[identity]
        positions = latest.get(index)
        if not positions:
            continue
        others = [rules for other, rules in latest.items() if other != index]
        if any(positions & rules for rules in others):
            reasons[index].append("RULE_MATCH_ANCHORS_MULTIPLE_RUNS")
            continue
        evidence = evidence_by_identity[identity]
        mine = anchor_processes(evidence, positions)
        if any(mine & anchor_processes(evidence, rules) for rules in others):
            reasons[index].append("RUN_ANCHORS_SHARE_PROCESSES")
            continue
        selected_by_run[index] = identity
    sharing: dict[tuple[str, int], list[int]] = defaultdict(list)
    for index, identity in selected_by_run.items():
        sharing[identity].append(index)
    scored_parts: dict[int, tuple[list[Any], dict[int, str], list[Any]]] = {}
    for index, identity in selected_by_run.items():
        evidence = evidence_by_identity[identity]
        found = match_processes(runs[index], evidence)
        verified = {
            p["manifest_step"]: p["process_instance_id"]
            for p in found
            if p["classification"] == "VERIFIED"
        }
        scored_parts[index] = (found, verified, compare_edges(runs[index], evidence, verified))
    edges_by_run = {index: parts[2] for index, parts in scored_parts.items()}
    results = []
    scored = set(selected_by_run.values())
    for index, run in enumerate(runs):
        candidates = [key for key, matches in associations.items() if index in matches]
        selected = selected_by_run.get(index)
        diagnostics = []
        if selected and len(groups[selected[0]]) > 1:
            diagnostics.append("SUPERSEDED_INCIDENT_VERSIONS")
        manifest = run.manifest
        row: dict[str, Any] = {
            "scenario": manifest.scenario,
            "endpoint_id": manifest.endpoint_id,
            "start_utc": manifest.start_utc,
            "end_utc": manifest.end_utc,
            "manifest": run.source,
            "expected_process_steps": list(run.processes),
            "incident_candidates": [
                version_ref(groups[key][-1])
                | {
                    "candidate_manifests": [
                        runs[i].source["name"] for i in sorted(associations[key])
                    ]
                }
                for key in candidates
            ],
        }
        if manifest.scenario in SINGLE_PROCESS_SCENARIOS:
            row["manifest_network"] = {
                "planned_targets": len(manifest.planned_targets),
                "attempt_outcomes": dict(
                    sorted(
                        Counter(
                            attempt.outcome for attempt in manifest.attempts
                        ).items()
                    )
                ),
                "socket_observations": sum(
                    isinstance(step, Connection) for step in manifest.steps
                ),
            }
            row["manifest_observation_gaps"] = manifest_observation_gaps(run)
        processes, edges, matched = [], [], {}
        if selected:
            evidence = evidence_by_identity[selected]
            processes, matched, edges = scored_parts[index]
            key = selected[0]
            if len(associations[key]) > 1:
                added = first_anchoring_version(
                    groups[key], [anchors_by_identity[i] for i in per_version(key)], index
                )
                if added != groups[key][0].incident.incident_version:
                    diagnostics.append("ANCHOR_ADDED_IN_LATER_VERSION")
                    row["anchor_added_in_version"] = added
            group = sharing[selected]
            if len(group) > 1:
                diagnostics.append("SHARED_INCIDENT")
                row["sharing_runs"] = [runs[i].source["name"] for i in group]
                edges, excluded, differ = shared_edges(index, group, edges_by_run, runs)
                if differ:
                    diagnostics.append("EDGE_VERDICTS_DIFFER_ACROSS_RUNS")
                if excluded:
                    row["edges_attributed_to_other_runs"] = excluded
                shared = sorted(
                    {
                        identity
                        for other in group
                        if other != index
                        for identity in set(scored_parts[other][1].values())
                        & set(matched.values())
                    }
                )
                if shared:
                    diagnostics.append("SHARED_PROCESS")
                    row["shared_processes"] = shared
                row["shared_incident_precision"] = shared_incident_precision(
                    group, edges_by_run
                )
            row.update(
                status="EVALUATED",
                root=root_result(run, evidence, matched),
                incident=version_ref(groups[selected[0]][-1]),
                evidence_integrity=audits[selected],
            )
        elif candidates:
            code = (
                "AMBIGUOUS_RUN_ASSOCIATION"
                if len(candidates) > 1 or len(associations[candidates[0]]) > 1
                else "LATEST_VERSION_HAS_NO_RUN_ANCHOR"
            )
            diagnostics.append(code)
            diagnostics.extend(reasons[index])
            changes = [
                change | {"runs": [runs[i].source["name"] for i in change["runs"]]}
                for key in candidates
                for change in version_changes[key]
            ]
            if changes:
                row["version_anchor_changes"] = changes
            row.update(
                status="AMBIGUOUS_INCIDENT",
                root={
                    "classification": UNVERIFIABLE,
                    "reason": "Incident association could not be established uniquely.",
                },
            )
        elif any(
            version.incident.endpoint_id == manifest.endpoint_id
            and (
                not version.incident.process_nodes
                or any(
                    not node.start_time_utc
                    or utc(manifest.start_utc)
                    <= utc(node.start_time_utc)
                    <= utc(manifest.end_utc)
                    for node in version.incident.process_nodes
                )
            )
            for versions in groups.values()
            for version in versions
        ):
            diagnostics.append("INSUFFICIENT_RUN_ASSOCIATION")
            row.update(
                status="UNASSOCIATED",
                root={
                    "classification": UNVERIFIABLE,
                    "reason": "Available incident timing and matched observations cannot establish a run association.",
                },
            )
        else:
            diagnostics.append("NO_INCIDENT_WITH_RUN_ANCHOR")
            row.update(
                status="MISSING_INCIDENT",
                root={
                    "classification": "MISSING_INCIDENT",
                    "reason": "No incident had a reliable endpoint, process and timing anchor for this manifest.",
                },
            )
            processes = [
                process_ref(run, step)
                | {"classification": "MISSING", "reason": "No associated incident."}
                for step in run.processes
            ]
        if not run.processes:
            diagnostics.append("NO_EXPECTED_PROCESSES")
        recall = fraction(len(matched), len(run.processes))
        if selected is None:
            recall["value"] = None
        edge_precision = precision(edges)
        if row.get("edges_attributed_to_other_runs"):
            edge_precision["excluded_edges"] = len(row["edges_attributed_to_other_runs"])
        missing_edges = unverified_relationships(run, edges)
        expected_total = len(unverified_relationships(run, []))
        coverage = fraction(expected_total - len(missing_edges), expected_total)
        if selected is None:
            coverage["value"] = None
        passed = (
            set(audits[selected]["passed_relationship_indices"]) if selected else set()
        )
        supported = {
            tuple(edge["manifest_steps"])
            for edge in edges
            if edge["classification"] == CORRECT
            and edge["relationship_index"] in passed
        }
        row.update(
            expected_edge_coverage=coverage,
            verified_correct_with_passing_edge_audit=(
                len(supported) if selected else None
            ),
            duplicate_relationship_indices=[
                edge["relationship_index"] for edge in edges if "duplicate_of" in edge
            ],
            association=(
                "ASSOCIATED"
                if selected
                else "AMBIGUOUS" if candidates else "UNASSOCIATED"
            ),
            diagnostics=diagnostics,
            process_recall=recall,
            processes=processes,
            missing_processes=[
                p["manifest_step"]
                for p in processes
                if p["classification"] == "MISSING"
            ],
            ambiguous_processes=[
                p["manifest_step"]
                for p in processes
                if p["classification"] == "AMBIGUOUS"
            ],
            unverifiable_processes=[
                p["manifest_step"]
                for p in processes
                if p["classification"] == "UNVERIFIABLE"
            ],
            edge_precision=edge_precision,
            relationships=edges,
            unverified_expected_relationships=(
                missing_edges
                if row["status"] not in ("AMBIGUOUS_INCIDENT", "UNASSOCIATED")
                else []
            ),
        )
        results.append(row)
    return {
        "report_format_version": "2.0",
        "status": (
            "COMPLETED"
            if all(row["status"] == "EVALUATED" for row in results)
            else "COMPLETED_WITH_UNRESOLVED_RUNS"
        ),
        "provenance": {"caller_declared": provenance, "acquisition_verified": False},
        "incident_input": source,
        "runs": results,
        "other_incident_audits": [
            version_ref(version)
            | {
                "status": (
                    "SUPERSEDED"
                    if version is not versions[-1]
                    else "NOT_SELECTED" if associations[key] else "NO_MATCHING_MANIFEST"
                ),
                "evidence_integrity": audits[(key, version.incident.incident_version)],
            }
            for key, versions in groups.items()
            for version in versions
            if (key, version.incident.incident_version) not in scored
        ],
        "limitations": LIMITATIONS,
    }
