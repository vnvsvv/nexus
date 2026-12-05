"""M7 case A: one run across linked incidents (design m7-linked-incidents rev 5, §2.2, §4).

Every member incident is still audited on its own. These functions only combine the
per-member results into run-level figures, counting each manifest observation and
each claim once.
"""

from collections import defaultdict
from typing import Any

from nexus_contracts import Incident

from .evidence import Evidence, target_tuple
from .inputs import Run
from .links import colliding_keys, observation_key

CORRECT = "VERIFIED_CORRECT"
INCORRECT = "VERIFIED_INCORRECT"
UNVERIFIABLE = "UNVERIFIABLE"
CROSS = "CROSS_INCIDENT_CONFLICT"
EVENT_ID_CONTENT_CONFLICT = "EVENT_ID_CONTENT_CONFLICT"

PROCESS_FIELDS = ("pid", "binary", "start_time_utc", "end_time_utc", "parent_process_instance_id")
EVENT_FIELDS = ("pid", "ppid", "binary", "parent_process_instance_id", "process_start_time_utc")
# Payload fields outside the observation key (§2.1); the 6-tuple, path, operation and
# query are in the key, so a difference there is a different observation.
PAYLOAD_FIELDS = (("file", "new_path"), ("dns", "answers"), ("exit", "exit_code"), ("exit", "signal"))


def ref(incident: Incident) -> dict[str, Any]:
    return {"incident_id": incident.incident_id, "version": incident.incident_version}


# PENDING ANAS'S CONFIRMATION (stricter than design §2.2, which treats placeholder vs
# native as "not a conflict"): a placeholder still states a PID and an executable, so
# two different known values are a contradiction even when one side is a placeholder.
# Only these identity fields are compared then; a placeholder has no start time and
# its parent link is weaker. Core writes 0 and "<unknown>" for values a placeholder
# does not know (endpoint-core graph.py:67, :115-116); those count as missing.
PLACEHOLDER_IDENTITY_FIELDS = ("pid", "binary")
UNKNOWN_PLACEHOLDER_VALUES = {"pid": 0, "binary": "<unknown>"}


def process_values(node: Any, fields: tuple[str, ...]) -> list[Any]:
    values = []
    for name in fields:
        value = getattr(node, name)
        if node.placeholder and value == UNKNOWN_PLACEHOLDER_VALUES.get(name, object()):
            value = None
        values.append(value)
    return values


def differing(fields: list[tuple[str, Any, Any]]) -> list[str]:
    return [name for name, a, b in fields if a is not None and b is not None and a != b]


def event_fields(event: Any) -> list[tuple[str, Any]]:
    values = [(name, getattr(event, name)) for name in EVENT_FIELDS]
    for part, name in PAYLOAD_FIELDS:
        payload = getattr(event, part)
        values.append((f"{part}.{name}", None if payload is None else getattr(payload, name)))
    return values


def cross_conflicts(members: list[Incident]) -> dict[str, Any]:
    """§2.2: same identity, both give a value, the values differ. Placeholders, missing
    fields, absent objects and different random IDs are not conflicts."""
    entries: list[dict[str, Any]] = []
    processes: set[str] = set()
    event_ids: set[str] = set()
    collisions = {member.incident_id: colliding_keys(member) for member in members}
    for i, first in enumerate(members):
        for second in members[i + 1:]:
            pair = [ref(first), ref(second)]
            nodes = {node.process_instance_id: node for node in second.process_nodes}
            for node in first.process_nodes:
                other = nodes.get(node.process_instance_id)
                if other is None:
                    continue
                compared = (
                    PLACEHOLDER_IDENTITY_FIELDS
                    if node.placeholder or other.placeholder
                    else PROCESS_FIELDS
                )
                fields = differing(
                    list(
                        zip(
                            compared,
                            process_values(node, compared),
                            process_values(other, compared),
                            strict=True,
                        )
                    )
                )
                if fields:
                    processes.add(node.process_instance_id)
                    entries.append(
                        {"code": CROSS, "kind": "process", "key": node.process_instance_id,
                         "fields": fields, "incidents": pair}
                    )
            by_id = {item.event_id: item for item in second.evidence}
            by_key = defaultdict(list)
            for item in second.evidence:
                key = observation_key(item.event)
                if key not in collisions[second.incident_id]:
                    by_key[key].append(item)
            for item in first.evidence:
                twin = by_id.get(item.event_id)
                if twin is not None:
                    if twin.event != item.event:
                        event_ids.add(item.event_id)
                        if item.event.event_type in ("process_start", "process_exit"):
                            processes.add(item.event.process_instance_id)
                        entries.append(
                            {"code": EVENT_ID_CONTENT_CONFLICT, "kind": "event",
                             "key": item.event_id, "incidents": pair}
                        )
                    continue
                key = observation_key(item.event)
                if key in collisions[first.incident_id]:
                    continue
                for other in by_key.get(key, []):
                    if other.event_id == item.event_id:
                        continue
                    a, b = event_fields(item.event), event_fields(other.event)
                    fields = differing([(n, x, y) for (n, x), (_, y) in zip(a, b, strict=True)])
                    if fields:
                        event_ids.update((item.event_id, other.event_id))
                        if item.event.event_type in ("process_start", "process_exit"):
                            processes.add(item.event.process_instance_id)
                        entries.append(
                            {"code": CROSS, "kind": "event", "key": repr(key),
                             "fields": fields, "incidents": pair}
                        )
            connections = {}
            events_second = {item.event_id: item.event for item in second.evidence}
            for connection in second.connections:
                for evidence_id in connection.evidence_event_ids:
                    if (event := events_second.get(evidence_id)) is not None:
                        connections[observation_key(event)] = connection
            events_first = {item.event_id: item.event for item in first.evidence}
            for connection in first.connections:
                for evidence_id in connection.evidence_event_ids:
                    event = events_first.get(evidence_id)
                    if event is None:
                        continue
                    other = connections.get(observation_key(event))
                    if other is None:
                        continue
                    fields = differing(
                        [(name, getattr(connection, name), getattr(other, name))
                         for name in ("direction", "first_seen_utc")]
                    )
                    if fields:
                        event_ids.update(connection.evidence_event_ids)
                        event_ids.update(other.evidence_event_ids)
                        entries.append(
                            {"code": CROSS, "kind": "connection", "key": repr(observation_key(event)),
                             "fields": fields, "incidents": pair}
                        )
    return {
        "entries": entries,
        "processes": processes,
        "event_ids": event_ids,
        "collisions": any(collisions.values()),
    }


# The only reasons a member may fail to verify X without contradicting the step (§4).
ALLOWED_UNVERIFIABLE_CAUSES = frozenset({"placeholder", "unknown_timing"})


def combine_processes(
    run: Run,
    member_rows: list[tuple[Incident, Evidence, list[dict[str, Any]]]],
    conflicted: set[str],
    causes: list[dict[int, set[str]]] | None = None,
) -> list[dict[str, Any]]:
    """§4 recall: a step is VERIFIED as X if some member verifies X and every other
    member verifies X, misses it, or cannot verify it ONLY because X is a placeholder
    or has unknown timing there. `causes` holds, per member, the reasons
    `match_processes` recorded for each generic UNVERIFIABLE step. A row whose causes
    are unknown, or include any contradiction (conflicting ancestry, a dispute in that
    member's own audit, a lifetime conflict), blocks the step."""
    member_causes = causes if causes is not None else [{} for _ in member_rows]
    by_step: dict[int, list[tuple[Incident, Evidence, dict[str, Any], set[str] | None]]] = (
        defaultdict(list)
    )
    for (incident, evidence, rows), step_causes in zip(member_rows, member_causes, strict=True):
        for row in rows:
            by_step[row["manifest_step"]].append(
                (incident, evidence, row, step_causes.get(row["manifest_step"]))
            )
    combined = []
    for step, entries in by_step.items():
        rows = [row for _, _, row, _ in entries]
        base = {key: rows[0][key] for key in ("manifest_step", "pid", "binary", "parent_pid") if key in rows[0]}
        base["candidate_process_instance_ids"] = sorted(
            {identity for row in rows for identity in row.get("candidate_process_instance_ids", [])}
        )
        base["member_classifications"] = [
            ref(incident) | {"classification": row["classification"]} for incident, _, row, _ in entries
        ]
        verified = {row["process_instance_id"] for row in rows if row["classification"] == "VERIFIED"}
        if len(verified) > 1:
            combined.append(base | {"classification": UNVERIFIABLE, "reason_code": CROSS,
                                    "reason": "Members verify this step as different process identities."})
            continue
        if verified:
            (identity,) = verified
            foreign = any(
                set(row.get("candidate_process_instance_ids", [])) - {identity} for row in rows
            )
            blocking = [
                row for _, evidence, row, row_causes in entries
                if row["classification"] == "AMBIGUOUS"
                or (
                    row["classification"] == UNVERIFIABLE
                    and (
                        "reason_code" in row
                        or identity in evidence.conflicted_processes
                        or not row_causes
                        or not row_causes <= ALLOWED_UNVERIFIABLE_CAUSES
                    )
                )
            ]
            if foreign:
                combined.append(base | {"classification": "AMBIGUOUS",
                                        "reason": "A member offers a different candidate identity for this step."})
            elif blocking or identity in conflicted:
                combined.append(base | {"classification": UNVERIFIABLE, "reason_code": CROSS,
                                        "reason": "Members disagree about this process identity."})
            else:
                verified_row = next(row for row in rows if row["classification"] == "VERIFIED")
                result = base | {"classification": "VERIFIED", "process_instance_id": identity,
                                 "reason": verified_row["reason"]}
                if any(row.get("parent_pid_conflict") for row in rows):
                    result["parent_pid_conflict"] = True
                combined.append(result)
            continue
        for wanted in ("AMBIGUOUS", UNVERIFIABLE):
            first = next((row for row in rows if row["classification"] == wanted), None)
            if first is not None:
                extra = {"reason_code": first["reason_code"]} if "reason_code" in first else {}
                combined.append(base | {"classification": wanted, "reason": first["reason"]} | extra)
                break
        else:
            combined.append(base | {"classification": "MISSING", "reason": rows[0]["reason"]})
    return combined


# Review item 2. The ONLY edge reasons that mean a member merely lacks evidence for a
# claim. Any other UNVERIFIABLE row (a contradiction, an ambiguity, a reason_code, an
# unknown or absent reason) or a row that fails its member's own edge audit disputes
# the claim: it withholds another member's correct verdict and stays in a shared
# run's denominator. compare.py builds these exact texts.
SOCKET_FIELDS_MISSING = "Socket comparison lacks independent or reported fields"
MISSING_EVIDENCE_REASONS = frozenset(
    {
        "Child process was not independently identified.",
        "Source process was not independently identified.",
        "Manifest parent PID or reported parent process identity is unavailable.",
        "No usable file event locates the reported access in time.",
        "No usable network event locates the reported connection in time.",
        "No socket observation for this process and time.",
        "No independent socket observation identifies this occurrence.",
    }
)
# The only edge-audit findings that mean the member merely does not hold the support
# (it lives in another member). Any other finding on the edge is a dispute.
MISSING_EVIDENCE_FINDINGS = frozenset({"UNKNOWN_EVIDENCE_ID", "RELATIONSHIP_PROCESS_MISSING"})
DISPUTED = "MEMBER_DISPUTES_CLAIM"


def audit_disputes(audit: dict[str, Any]) -> set[int]:
    """Relationship indices whose own audit disputes them: a finding on the edge whose
    code is not in MISSING_EVIDENCE_FINDINGS."""
    disputed = set()
    for finding in audit["findings"]:
        kind, _, rest = finding["location"].partition("/")
        index = rest.split("/")[0]
        if kind == "relationships" and index.isdigit():
            if finding["code"] not in MISSING_EVIDENCE_FINDINGS:
                disputed.add(int(index))
    return disputed


def disputes(row: dict[str, Any], audit_disputed: set[int] | None) -> bool:
    """A non-correct edge row that contradicts, rather than merely fails to verify, its
    claim. `audit_disputed` comes from `audit_disputes` for the row's member (None:
    no audit known here)."""
    if row["classification"] == CORRECT:
        return False
    if audit_disputed is not None and row["relationship_index"] in audit_disputed:
        return True
    reason = row.get("reason", "")
    missing = reason in MISSING_EVIDENCE_REASONS or (
        reason.startswith(SOCKET_FIELDS_MISSING + ": ")
    )
    return row["classification"] != UNVERIFIABLE or "reason_code" in row or not missing


def mark_conflicts(rows: list[dict[str, Any]], conflicts: dict[str, Any]) -> list[dict[str, Any]]:
    """An edge that depends on a conflicting process or event gets no credit."""
    marked = []
    for row in rows:
        if (
            row["from"] in conflicts["processes"]
            or row["to"] in conflicts["processes"]
            or set(row["evidence_event_ids"]) & conflicts["event_ids"]
        ):
            row = row | {"classification": UNVERIFIABLE, "reason_code": CROSS,
                         "reason": "The edge depends on an object that linked incidents represent differently."}
        marked.append(row)
    return marked


def claim_key(row: dict[str, Any]) -> tuple[Any, ...]:
    target = (target_tuple(row["to"]) or row["to"]) if row["type"] == "CONNECTED_TO" else row["to"]
    return row["type"], row["from"], target


def combine_claims(
    member_rows: list[tuple[Incident, list[dict[str, Any]]]],
    audit_disputed: dict[str, set[int]] | None = None,
) -> list[dict[str, Any]]:
    """§4 precision: one row per claim (type, from, to), with one combined verdict.
    Correct plus incorrect is incorrect; a conflicting member makes it unverifiable; a
    member that disputes the claim (`disputes`) makes a correct one unverifiable
    (MEMBER_DISPUTES_CLAIM). `audit_disputed` maps incident_id to that member's
    `audit_disputes`."""
    claims: dict[tuple[Any, ...], list[tuple[Incident, dict[str, Any]]]] = {}
    for incident, rows in member_rows:
        for row in rows:
            claims.setdefault(claim_key(row), []).append((incident, row))
    audit = audit_disputed or {}
    no_reason = "A linked member disputes this claim (no reason given)."
    combined = []
    for position, entries in enumerate(claims.values()):
        rows = [row for _, row in entries]
        verdicts = {row["classification"] for row in rows}
        conflict = any(row.get("reason_code") == CROSS for row in rows)
        disputing = [
            row for incident, row in entries
            if disputes(row, None if audit_disputed is None else audit.get(incident.incident_id))
        ]
        if INCORRECT in verdicts:
            verdict = INCORRECT
        elif conflict:
            verdict = UNVERIFIABLE
        elif CORRECT in verdicts and disputing:
            verdict = UNVERIFIABLE
        elif CORRECT in verdicts:
            verdict = CORRECT
        else:
            verdict = UNVERIFIABLE
        preferred = [row for row in rows if row["classification"] == verdict]
        if verdict == UNVERIFIABLE and conflict:
            preferred = [row for row in rows if row.get("reason_code") == CROSS]
        elif verdict == UNVERIFIABLE and CORRECT in verdicts:
            preferred = disputing
        chosen = (preferred or rows)[0]
        result = {
            "relationship_index": position,
            "type": chosen["type"],
            "from": chosen["from"],
            "to": chosen["to"],
            "basis": chosen["basis"],
            "evidence_event_ids": sorted({e for row in rows for e in row["evidence_event_ids"]}),
            "classification": verdict,
            "reason": chosen.get("reason", no_reason),
            "manifest_steps": chosen["manifest_steps"] if verdict == chosen["classification"] else [],
            "member_rows": [
                ref(incident) | {"relationship_index": row["relationship_index"],
                                 "classification": row["classification"]}
                for incident, row in entries
            ],
        }
        if conflict and verdict == UNVERIFIABLE:
            result["reason_code"] = CROSS
        elif verdict == UNVERIFIABLE and CORRECT in verdicts:
            result["reason_code"] = DISPUTED
        if CORRECT in verdicts and INCORRECT in verdicts:
            result["linked_verdicts_differ"] = True
        combined.append(result)
    return combined


def combine_roots(
    run: Run,
    members: list[tuple[Incident, Evidence]],
    run_map: dict[int, str],
    conflicted: set[str],
) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """§4 root: grade every member; CORRECT only if one member is correct and none
    contradicts; correct plus incorrect is MIXED."""
    expected = run_map.get(run.root) if run.root is not None else None
    if expected is None:
        reason = (
            "The independent manifest does not establish an expected incident root."
            if run.manifest.root_pid is None
            else "No uniquely verified process for the manifest root across the linked incidents."
        )
        member_roots = [
            ref(incident) | {"reported_process_instance_id": incident.root_process_instance_id,
                             "classification": UNVERIFIABLE}
            for incident, _ in members
        ]
        result = {"classification": UNVERIFIABLE, "reason": reason}
        if run.root is not None:
            result["manifest_step"] = run.root
        return result, member_roots, []
    member_roots = []
    for incident, evidence in members:
        actual = incident.root_process_instance_id
        row = ref(incident) | {"reported_process_instance_id": actual}
        if expected not in {node.process_instance_id for node in incident.process_nodes}:
            row |= {"classification": UNVERIFIABLE, "reason_code": "EXPECTED_ROOT_NOT_IN_INCIDENT"}
        elif actual in evidence.conflicted_processes or actual in conflicted:
            row |= {"classification": UNVERIFIABLE, "reason_code": "ROOT_DISPUTED"}
        else:
            row["classification"] = "CORRECT" if actual == expected else "INCORRECT"
        member_roots.append(row)
    verdicts = [row["classification"] for row in member_roots]
    diagnostics = []
    if "CORRECT" in verdicts and "INCORRECT" in verdicts:
        classification = "MIXED"
        diagnostics.append("LINKED_INCIDENT_ROOTS_DISAGREE")
    elif "CORRECT" in verdicts:
        classification = "CORRECT"
        if UNVERIFIABLE in verdicts:
            diagnostics.append("ROOT_UNVERIFIABLE_IN_SOME_MEMBERS")
    elif "INCORRECT" in verdicts:
        classification = "INCORRECT"
    else:
        classification = UNVERIFIABLE
    result = {
        "classification": classification,
        "reason": "Graded every linked member's reported root against the run-level expected root.",
        "expected_process_instance_id": expected,
        "manifest_step": run.root,
    }
    return result, member_roots, diagnostics
