"""Case C (design §6): a run present only as context, proven by a Core suppression record.

M7 does not decide whether the engine would have suppressed a run. A run is
CONTEXT_ONLY only when a supplied record satisfies C1-C5. Records never anchor a run and
never change an anchored run's status. Records are format 1.0 of the suppression-record
interface rev 3: each bound event is checked by its digest (digest.py) against the event
published in the incident version, never by event id alone.
"""

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Any

from nexus_endpoint_core.rules import Rule

from nexus_contracts.models import RuleMatch

from .compare import (
    UNVERIFIABLE,
    fraction,
    match_processes,
    sequence_rule_supported,
    single_process_run_supported,
    version_ref,
)
from .digest import digest_matches
from .evidence import Evidence, canonical_rules
from .inputs import SINGLE_PROCESS_SCENARIOS, Run, Version, utc
from .records import RecordFile, SuppressionRecord

SCENARIO_RULES = {"L1": "NX-LIN-001", **SINGLE_PROCESS_SCENARIOS}

CREDITED_DISPOSITIONS = {"merged", "duplicate"}

# `records_file_trusted` (reported in suppression_record_input). Rev 3 section 6 names these
# failures and says they "must not silently imply that the file is trustworthy"; it does not
# define the field. Our reading: any one of them, on any record, makes the whole file
# untrusted, and an untrusted file earns no CONTEXT_ONLY at all. Remove a name to let that
# failure deny only its own record. This list is not yet agreed with Core's owner. A named
# version that was not supplied is deliberately not in it (agreed): it denies its own record.
UNTRUSTING_FAILURES = frozenset(
    {
        "unknown_record_format_version",  # a record format other than 1.0
        "unknown_disposition",  # not one of Core's six dispositions
        "unknown_evidence",  # not complete, partial or none
        "unknown_rule",  # (rule_id, rule_version) is not in contracts/rules
        # A merged or duplicate, complete record: a bound event's published content in the
        # named version has another digest, or the event is not in that version.
        "digest_mismatch",
        # Same kind of record: its root is not the root of the named version.
        "root_differs",
    }
)
# Agreed with Core's owner: records of an incomplete file stay usable, so a run can be
# CONTEXT_ONLY, marked RECORD_FILE_INCOMPLETE and provisional. It earns no detection credit
# and nothing that depends on C5 uniqueness: no sharing of the incident with the detected
# run, and no removal from a detection rate. False withholds CONTEXT_ONLY altogether.
CREDIT_FROM_INCOMPLETE_FILE = True

# How far a record got towards tying a run. Higher is further.
(
    NO_RECORD,
    VALUE_UNKNOWN,
    RULE_UNKNOWN,
    DISPOSITION_NO_CREDIT,
    EVIDENCE_INCOMPLETE,
    NOT_IN_INCIDENT,
    NAMED_VERSION_NOT_SUPPLIED,
    VERSION_LACKS_EVIDENCE,
    EVENT_DIGEST_MISMATCH,
    ROOT_CONTRADICTS_INCIDENT,
    NOT_TIED,
    TIED,
) = range(12)
REASONS = {
    VALUE_UNKNOWN: "RECORD_VALUE_UNKNOWN",
    RULE_UNKNOWN: "RECORD_RULE_UNKNOWN",
    DISPOSITION_NO_CREDIT: "RECORD_DISPOSITION_NO_CREDIT",
    EVIDENCE_INCOMPLETE: "RECORD_EVIDENCE_INCOMPLETE",
    NOT_IN_INCIDENT: "RECORD_NOT_IN_INCIDENT",
    NAMED_VERSION_NOT_SUPPLIED: "RECORD_NAMED_VERSION_NOT_SUPPLIED",
    VERSION_LACKS_EVIDENCE: "RECORD_VERSION_LACKS_EVIDENCE",
    EVENT_DIGEST_MISMATCH: "RECORD_EVENT_DIGEST_MISMATCH",
    ROOT_CONTRADICTS_INCIDENT: "RECORD_ROOT_CONTRADICTS_INCIDENT",
    NOT_TIED: "RECORD_NOT_TIED",
}
UNRESOLVED = ("UNASSOCIATED", "MISSING_INCIDENT")
REPLACED_DIAGNOSTICS = {"INSUFFICIENT_RUN_ASSOCIATION", "NO_INCIDENT_WITH_RUN_ANCHOR"}
STRICT_LABEL = "recommended official (pending team confirmation)"


@dataclass
class Placement:
    """C2's result for one record: the version checked and the roles of its bound events."""

    level: int  # a failure level below TIED, or TIED when it holds
    version: Version | None = None  # the named version, when supplied
    # Named version not supplied: the latest later version of the incident, used only to
    # decide whether to flag POSSIBLE_CONTEXT_REPEAT. Never checked, never credited.
    flag_version: Version | None = None
    # Core said `complete`, but a bound event is missing from the named version or its
    # published content has another digest (M7 never trusts Core's evidence alone).
    evidence_disagrees: bool = False
    failure: str | None = None  # a name in UNTRUSTING_FAILURES found while placing
    context_steps: list[str] = field(default_factory=list)
    reused_steps: list[str] = field(default_factory=list)
    view: tuple[Evidence, RuleMatch, bool] | None = None


def counting_process_fits(record: SuppressionRecord, rule: Rule) -> bool:
    """Rev 3 section 2: a threshold rule's record names its counting process; a single or
    sequence rule's record has none. Decided by the canonical rule's kind."""
    return (record.counting_process_instance_id is not None) == (rule.kind == "threshold")


def place(record: SuppressionRecord, groups: dict[str, list[Version]]) -> Placement:
    """C1 disposition and C2 on the exact named version (rev 3 sections 5-6).

    Only Core's merged or duplicate records with `evidence: complete` go on to M7's own
    checks; every other disposition or evidence value earns nothing.

    A later version is never checked in its place: A4b-B re-ranks the context pool, so a
    later version is not assumed to keep the context. When the named version is not
    supplied the record earns nothing and the row says NAMED_VERSION_NOT_SUPPLIED."""
    if record.unknown_values():
        return Placement(VALUE_UNKNOWN)
    rule = canonical_rules().get((record.rule_id, record.rule_version))
    if rule is None:  # never substituted by another version
        return Placement(RULE_UNKNOWN)
    if record.disposition not in CREDITED_DISPOSITIONS:
        return Placement(DISPOSITION_NO_CREDIT)
    if record.evidence != "complete":
        return Placement(EVIDENCE_INCOMPLETE)
    if record.incident_version is None:
        return Placement(NOT_IN_INCIDENT)
    versions = groups.get(record.incident_id or "", [])
    named = [v for v in versions if v.incident.incident_version == record.incident_version]
    if not named:  # denies this record only: the file stays trusted
        if not versions:
            return Placement(NOT_IN_INCIDENT)
        later = [v for v in versions if v.incident.incident_version > record.incident_version]
        return Placement(NAMED_VERSION_NOT_SUPPLIED, flag_version=later[-1] if later else None)
    version = named[0]
    incident = version.incident
    if (incident.endpoint_id, incident.os) != (record.endpoint_id, record.os):
        return Placement(VERSION_LACKS_EVIDENCE)
    items = defaultdict(list)
    for item in incident.evidence:
        items[item.event_id].append(item)
    bound = {ref for rule in incident.rule_matches for ref in rule.bindings.values()}
    placement = Placement(TIED, version)
    for step, ref in sorted(record.bindings.items()):
        # Rev 3 sections 4-5: the event published under this id must hash to the record's
        # digest; membership by event id never counts.
        if not items[ref]:
            return Placement(
                VERSION_LACKS_EVIDENCE, version, evidence_disagrees=True, failure="digest_mismatch"
            )
        digest = record.bound_events[step].event_sha256
        if not all(digest_matches(item.event, digest) for item in items[ref]):
            return Placement(
                EVENT_DIGEST_MISMATCH, version, evidence_disagrees=True, failure="digest_mismatch"
            )
        roles = {item.role for item in items[ref]}
        if len(roles) != 1:
            return Placement(VERSION_LACKS_EVIDENCE, version)
        (role,) = roles
        if role == "context" and ref not in bound:
            placement.context_steps.append(step)
        elif role == "matched" and ref in bound:
            placement.reused_steps.append(step)
        else:
            return Placement(VERSION_LACKS_EVIDENCE, version)
    if not placement.context_steps:
        return Placement(NOT_IN_INCIDENT, version)
    # The record's suppression key belongs to the incident that holds the context, and a
    # rolled-over successor keeps that root: another root contradicts the placement.
    if record.root_process_instance_id != incident.root_process_instance_id:
        return Placement(ROOT_CONTRADICTS_INCIDENT, version, failure="root_differs")
    # Checks the reader cannot make without the events (rev 3 section 2): the trigger is
    # bound, matched_at_utc is the latest bound event's time, the counting process fits
    # the rule's kind. Failing any of them, the record cannot tie.
    times = [items[ref][0].event.timestamp_utc for ref in record.bindings.values()]
    if (
        record.trigger_event_id not in record.bindings.values()
        or record.matched_time() != max(map(utc, times))
        or not counting_process_fits(record, rule)
    ):
        return Placement(NOT_TIED, version)
    placement.view = record_view(record, version, placement.context_steps)
    return placement


def untrusting_failures(record: SuppressionRecord, placement: Placement) -> set[str]:
    """This record's failures that make the file untrusted. Digests, roots and versions are
    checked only for records that could earn credit (merged or duplicate, complete)."""
    found = {f"unknown_{name}" for name in record.unknown_values()}
    if not record.rule_known():
        found.add("unknown_rule")
    if placement.failure:
        found.add(placement.failure)
    return found & UNTRUSTING_FAILURES


def credit_withheld(records: RecordFile | None) -> list[str]:
    """Why no record of this file may earn CONTEXT_ONLY (empty: they may)."""
    if records is None:
        return []
    reasons = [] if records.trusted else ["RECORD_FILE_UNTRUSTED"]
    if not records.complete and not CREDIT_FROM_INCOMPLETE_FILE:
        reasons.append("RECORD_FILE_INCOMPLETE")
    return reasons


def record_view(
    record: SuppressionRecord, version: Version, context_steps: list[str]
) -> tuple[Evidence, RuleMatch, bool]:
    """The checked version with the record as one more rule match, its context events
    in the matched role (§6 C3: the only change). Returns the view, the record's rule
    match, and whether the existing binding checks (type, predicates, lineage, witness
    set) accept it."""
    incident = version.incident
    switched = {record.bindings[step] for step in context_steps}
    evidence = [
        item.model_copy(update={"role": "matched"}) if item.event_id in switched else item
        for item in incident.evidence
    ]
    rule = RuleMatch(
        rule_id=record.rule_id,
        rule_version=record.rule_version,
        matched_at_utc=record.matched_at_utc,
        bindings=dict(record.bindings),
    )
    position = len(incident.rule_matches)
    view = Evidence(
        incident.model_copy(
            update={"evidence": evidence, "rule_matches": [*incident.rule_matches, rule]}
        )
    )
    view.audit()
    prefix = f"rule_matches/{position}"
    accepted = not any(
        finding["location"] == prefix or finding["location"].startswith(prefix + "/")
        for finding in view.findings
    )
    return view, rule, accepted


def tie(record: SuppressionRecord, placement: Placement, run: Run) -> int:
    """C1 identity and C3 for one run; returns how far the record got."""
    manifest = run.manifest
    if (
        record.endpoint_id != manifest.endpoint_id
        or record.os != "linux"
        or record.rule_id != SCENARIO_RULES.get(manifest.scenario)
    ):
        return NO_RECORD
    if placement.level != TIED or placement.view is None:
        return placement.level
    view, rule, accepted = placement.view
    if not accepted:
        return NOT_TIED
    assignments = {
        row["manifest_step"]: row["process_instance_id"]
        for row in match_processes(run, view)
        if row["classification"] == "VERIFIED"
    }
    own = {record.bindings[step] for step in placement.context_steps}
    if manifest.scenario in SINGLE_PROCESS_SCENARIOS:
        witnesses, _ = view.single_process_witnesses(rule)
        context_witnesses = [event for event in witnesses if event.event_id in own]
        if record.counting_process_instance_id is not None and (
            any(
                event.process_instance_id != record.counting_process_instance_id
                for event in witnesses
            )
            or record.counting_process_instance_id not in assignments.values()
        ):
            return NOT_TIED
        supported = single_process_run_supported(
            run, view, assignments, rule, witnesses=context_witnesses
        )
    else:
        # Reused matched events do not tie by themselves (§6 C3, rev 5).
        restricted = rule.model_copy(
            update={"bindings": {s: r for s, r in rule.bindings.items() if r in own}}
        )
        supported = sequence_rule_supported(run, view, assignments, restricted)
    return TIED if supported else NOT_TIED


def context_present(run: Run, evidence: list[Evidence]) -> bool:
    """§6: some supplied incident version holds context-role evidence of a process
    verified for the run. Every version is checked, not only the latest: under A4b-B a
    later version can drop context an earlier one held."""
    for found in evidence:
        incident = found.incident
        if incident.os != "linux" or incident.endpoint_id != run.manifest.endpoint_id:
            continue
        verified = {
            row["process_instance_id"]
            for row in match_processes(run, found)
            if row["classification"] == "VERIFIED"
        }
        if any(
            item.role == "context" and item.event.process_instance_id in verified
            for item in found.items.values()
        ):
            return True
    return False


def holds_run_process(run: Run, version: Version | None) -> bool:
    """The version holds a process verified for the run (node or event)."""
    if version is None:
        return False
    rows = match_processes(run, Evidence(version.incident))
    return any(row["classification"] == "VERIFIED" for row in rows)


def possible_repeat_reason(records: RecordFile | None, levels: list[int]) -> str:
    """PROVISIONAL (decision 6, until Anas confirms): NO_SUPPRESSION_RECORD only when the
    file holds no record for the run's rule and endpoint; otherwise the furthest
    condition any record reached. It names the diagnostic's reason only."""
    if records is None:
        return "RECORDS_NOT_SUPPLIED"
    furthest = max(levels, default=NO_RECORD)
    if furthest == TIED:  # a record ties the run, but the file's credit is withheld
        return "RECORDS_UNTRUSTED" if not records.trusted else "RECORDS_INCOMPLETE"
    if furthest == NO_RECORD:
        if records.vouches_for_absence:
            return "NO_SUPPRESSION_RECORD"
        return "RECORDS_INCOMPLETE" if not records.complete else "RECORDS_UNTRUSTED"
    return REASONS[furthest]


def unresolved_row(row: dict[str, Any], status: str, diagnostic: str) -> None:
    row["diagnostics"] = [
        code for code in row["diagnostics"] if code not in REPLACED_DIAGNOSTICS
    ] + [diagnostic]
    row.update(
        status=status,
        processes=[],
        missing_processes=[],
        ambiguous_processes=[],
        unverifiable_processes=[],
        unverified_expected_relationships=[],
    )


@dataclass
class Resolution:
    """C1-C5 decided before any run is scored, because a CONTEXT_ONLY run joins its
    incident's sharing runs (§5) and so changes the detected run's precision."""

    records: RecordFile | None
    placements: list[Placement]
    levels: list[list[int]]  # per record, per run
    unanchored: set[int]
    context: dict[int, list[int]]  # run -> records tying it alone
    competing: dict[int, list[int]]
    own_repeats: Counter[int]
    evaluated: set[int]

    @property
    def provisional(self) -> bool:
        """The record file is incomplete: a competing record may be lost, so C5 uniqueness
        is not certified for anything resolved from it."""
        return self.records is not None and not self.records.complete

    def context_only(self) -> dict[int, str]:
        """Run -> its single context incident (C5 compatible records only); empty when the
        file's credit is withheld."""
        assert self.records is not None or not self.context
        if credit_withheld(self.records):
            return {}
        result = {}
        for index, positions in self.context.items():
            incidents = {self.records.entries[p].record.incident_id for p in positions}  # type: ignore[union-attr]
            if positions and index not in self.competing and len(incidents) == 1:
                (key,) = incidents
                assert key is not None
                result[index] = key
        return result


def resolve_context(
    runs: list[Run],
    groups: dict[str, list[Version]],
    records: RecordFile | None,
    anchored: set[int],
    evaluated: set[int],
) -> Resolution:
    """C1-C5 per record and run. `anchored` holds every run some rule match anchors (C4
    fails); `evaluated` the runs that are EVALUATED."""
    entries = records.entries if records else []
    placements = [place(entry.record, groups) for entry in entries]
    if records is not None:
        found = Counter(
            name
            for entry, placement in zip(entries, placements, strict=True)
            for name in untrusting_failures(entry.record, placement)
        )
        records.distrust = dict(sorted(found.items()))
    levels = [
        [tie(entry.record, placement, run) for run in runs]
        for entry, placement in zip(entries, placements, strict=True)
    ]
    unanchored = set(range(len(runs))) - anchored
    context: dict[int, list[int]] = defaultdict(list)
    competing: dict[int, list[int]] = defaultdict(list)
    own_repeats: Counter[int] = Counter()
    for position, row_levels in enumerate(levels):
        tied = {i for i, level in enumerate(row_levels) if level == TIED}
        loose = tied & unanchored
        if len(loose) > 1 or (loose and tied - loose):
            for i in loose:
                competing[i].append(position)
        elif loose:
            context[next(iter(loose))].append(position)
        elif len(tied) == 1 and next(iter(tied)) in evaluated:
            own_repeats[next(iter(tied))] += 1
    return Resolution(
        records,
        placements,
        levels,
        unanchored,
        dict(context),
        dict(competing),
        own_repeats,
        evaluated,
    )


def apply_context_records(
    runs: list[Run],
    results: list[dict[str, Any]],
    groups: dict[str, list[Version]],
    supplied: list[Evidence],
    resolution: Resolution,
    reconstruction: dict[int, dict[str, Any]],
) -> None:
    """Write the C1-C5 outcome and POSSIBLE_CONTEXT_REPEAT into the rows `evaluate` built."""
    records, placements, levels = resolution.records, resolution.placements, resolution.levels
    entries = records.entries if records else []
    context, competing = resolution.context, resolution.competing
    unresolved = {i for i, row in enumerate(results) if row["status"] in UNRESOLVED}
    assert unresolved == resolution.unanchored

    def refs(positions: list[int]) -> list[dict[str, Any]]:
        assert records is not None
        return [records.ref(entries[p]) for p in positions]

    def from_records(row: dict[str, Any], status: str, diagnostic: str) -> None:
        """A row resolved from records. From an incomplete file a competing record may
        be lost, so C5 uniqueness cannot be certified: the row says so (review item 3). A
        record of an untrusted file could be such a competitor too (rev 3 section 6)."""
        assert records is not None
        unresolved_row(row, status, diagnostic)
        if not records.complete:
            row["diagnostics"].append("RECORD_FILE_INCOMPLETE")
        if not records.trusted:
            row["diagnostics"].append("RECORD_FILE_UNTRUSTED")

    withheld = credit_withheld(records)
    uncredited: list[int] = []  # runs a record ties but the file may not credit
    for index in sorted(unresolved):
        row = results[index]
        if competing.get(index):
            from_records(row, "AMBIGUOUS_INCIDENT", "CONTEXT_RECORD_TIES_MULTIPLE_RUNS")
            row.update(
                association="AMBIGUOUS",
                suppression_records=refs(competing[index]),
                root={
                    "classification": UNVERIFIABLE,
                    "reason": "One suppression record ties this run and another run.",
                },
            )
            continue
        if not context.get(index):
            continue
        incidents = {entries[p].record.incident_id for p in context[index]}
        if len(incidents) > 1:
            from_records(row, "AMBIGUOUS_INCIDENT", "MULTIPLE_CONTEXT_REPRESENTATIONS")
            row.update(
                association="AMBIGUOUS",
                suppression_records=refs(context[index]),
                root={
                    "classification": UNVERIFIABLE,
                    "reason": "Suppression records place this run in different incidents.",
                },
            )
            continue
        (key,) = incidents
        assert key is not None
        if withheld:
            uncredited.append(index)
            continue
        from_records(row, "CONTEXT_ONLY", "RUN_REPRESENTED_AS_CONTEXT")
        row.update(
            association="CONTEXT_ONLY",
            detection_credit=False,
            **({"provisional": True} if resolution.provisional else {}),
            context_incident=version_ref(groups[key][-1]),
            context_records=len(context[index]),
            suppression_records=refs(context[index]),
            context_tie=[
                {
                    "occurrence_id": entries[p].record.occurrence_id,
                    "checked_version": placements[p].version.incident.incident_version,
                    "context_steps": placements[p].context_steps,
                    "reused_matched_steps": placements[p].reused_steps,
                }
                for p in context[index]
                if placements[p].version is not None
            ],
            root={
                "classification": UNVERIFIABLE,
                "reason_code": "CONTEXT_ONLY_RUN",
                "reason": "The incident's root belongs to the detection that opened it.",
            },
        )
        if index in reconstruction:
            row["context_reconstruction"] = reconstruction[index]
    for index, count in resolution.own_repeats.items():
        results[index]["own_repeat_records"] = count
    for index, (run, row) in enumerate(zip(runs, results, strict=True)):
        if row["status"] not in UNRESOLVED:
            continue
        # A record naming an unsupplied version flags the run even when the later version
        # dropped its context events, if that version still holds the run's process
        # (a diagnostic only: that version is never checked or credited).
        unsupplied = any(
            row_levels[index] == NAMED_VERSION_NOT_SUPPLIED
            and holds_run_process(run, placements[p].flag_version)
            for p, row_levels in enumerate(levels)
        )
        if unsupplied or context_present(run, supplied):
            row["diagnostics"].append("POSSIBLE_CONTEXT_REPEAT")
            row["possible_context_repeat_reason"] = possible_repeat_reason(
                records, [row_levels[index] for row_levels in levels]
            )
        if any(
            row_levels[index] > NO_RECORD and placements[p].evidence_disagrees
            for p, row_levels in enumerate(levels)
        ):
            row["diagnostics"].append("RECORD_EVIDENCE_DISAGREES")
    for index in uncredited:
        results[index]["diagnostics"] += withheld


def record_reason(position: int, resolution: Resolution) -> str:
    """Why record `position` gave no CONTEXT_ONLY credit. Its own failure comes first; a
    record that ties a run then names what stopped the credit."""
    placement, levels = resolution.placements[position], resolution.levels[position]
    if placement.level != TIED:
        return REASONS[placement.level]
    tied = {i for i, level in enumerate(levels) if level == TIED}
    if not tied:
        return "RECORD_NOT_TIED" if max(levels, default=NO_RECORD) else "NO_MATCHING_RUN"
    if any(position in positions for positions in resolution.competing.values()):
        return "CONTEXT_RECORD_TIES_MULTIPLE_RUNS"
    for index, positions in resolution.context.items():
        if position in positions:
            entries = resolution.records.entries  # type: ignore[union-attr]
            if len({entries[p].record.incident_id for p in positions}) > 1:
                return "MULTIPLE_CONTEXT_REPRESENTATIONS"
            if index in resolution.competing:
                return "CONTEXT_RECORD_TIES_MULTIPLE_RUNS"
            return credit_withheld(resolution.records)[0]
    return "REPEATS_DETECTED_RUN" if tied & resolution.evaluated else "RUN_ALREADY_ANCHORED"


def record_breakdown(runs: list[Run], resolution: Resolution) -> list[dict[str, Any]]:
    """One row per record (exact duplicate lines collapsed): what Core wrote, whether M7
    gave CONTEXT_ONLY credit, and why not. `evidence` is Core's claim; None means the
    record carries none. Values M7 does not know are listed in `unknown_values`."""
    records = resolution.records
    if records is None:
        return []
    credited = {
        position: runs[index].source["name"]
        for index in resolution.context_only()
        for position in resolution.context[index]
    }
    rows = []
    for position, entry in enumerate(records.entries):
        record = entry.record
        row: dict[str, Any] = {
            "line": entry.line,
            "occurrence_id": record.occurrence_id,
            "rule_id": record.rule_id,
            "rule_version": record.rule_version,
            "disposition": record.disposition,
            "evidence": record.evidence,
            "credit": position in credited,
            "reason_code": record_reason(position, resolution)
            if position not in credited
            else "CONTEXT_ONLY_PROVISIONAL"
            if resolution.provisional
            else "CONTEXT_ONLY_CREDIT",
        }
        unknown = record.unknown_values()
        if not record.rule_known():
            unknown.append("rule_id/rule_version")
        if unknown:
            row["unknown_values"] = unknown
        if resolution.placements[position].evidence_disagrees:
            row["evidence_disagrees"] = True
        if position in credited:
            row["run"] = credited[position]
            # C5 uniqueness needs a complete, trusted file (rev 3 section 7).
            row["uniqueness_certified"] = records.complete and records.trusted
        rows.append(row)
    return rows


def detection_rates(results: list[dict[str, Any]]) -> dict[str, Any]:
    """M13 (design §6): both rates, always together, with the counts."""

    def block(rows: list[dict[str, Any]]) -> dict[str, Any]:
        counts = Counter(row["status"] for row in rows)
        supplied, detected = len(rows), counts["EVALUATED"]
        context_only = counts["CONTEXT_ONLY"]
        # A provisional one stays in the denominator: leaving it out would raise the rate.
        provisional = sum(bool(row.get("provisional")) for row in rows)
        return {
            "supplied_runs": supplied,
            "status_counts": dict(sorted(counts.items())),
            "detected_runs": detected,
            "context_only_runs": context_only,
            **({"provisional_context_only_runs": provisional} if provisional else {}),
            "possible_context_repeat_runs": sum(
                "POSSIBLE_CONTEXT_REPEAT" in row["diagnostics"] for row in rows
            ),
            "detection_rate_context_only_counted_as_not_detected": fraction(
                detected, supplied
            )
            | {"label": STRICT_LABEL},
            "detection_rate_context_only_excluded": fraction(
                detected, supplied - (context_only - provisional)
            )
            | {"label": "informational"},
        }

    scenarios = sorted({row["scenario"] for row in results})
    return {
        "session": block(results),
        "per_scenario": {
            name: block([row for row in results if row["scenario"] == name])
            for name in scenarios
        },
    }

