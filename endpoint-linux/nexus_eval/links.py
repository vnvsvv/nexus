"""M7 identity rules across incident versions (design m7-linked-incidents rev 5, §3 step 4).

An anchor is (rule match, run). Within one incident ID a rule match keeps its
identity across versions through its rule and its bound event IDs, because A4a
copies frozen evidence verbatim. A later version may add anchors; an earlier anchor
that disappears, now anchors other runs, or comes back with different content makes
every run that the incident ever anchored ambiguous.
"""

import json
from collections import defaultdict
from typing import Any

from nexus_contracts import HostEvent, Incident
from nexus_contracts.models import RuleMatch
from pydantic import BaseModel

from .evidence import network_tuple
from .inputs import Version

ANCHOR_DISAPPEARED = "ANCHOR_DISAPPEARED"
ANCHOR_REPLACED = "ANCHOR_REPLACED"
ANCHOR_CONTRADICTED = "ANCHOR_CONTRADICTED"


def canonical(model: BaseModel | None) -> str | None:
    if model is None:
        return None
    return json.dumps(
        model.model_dump(mode="json", by_alias=True, exclude_none=True),
        sort_keys=True,
    )


def match_identity(rule: RuleMatch) -> tuple[Any, ...]:
    return rule.rule_id, tuple(sorted(rule.bindings.items()))


def published_items(version: Version) -> dict[str, tuple[str | None, ...]]:
    """Every published evidence item per event ID, as canonical JSON. The audited
    index is not used: it drops items that conflict with their node."""
    items: dict[str, list[str | None]] = {}
    for item in version.incident.evidence:
        items.setdefault(item.event_id, []).append(canonical(item))
    return {key: tuple(sorted(set(values), key=str)) for key, values in items.items()}


def match_content(
    rule: RuleMatch, items: dict[str, tuple[str | None, ...]]
) -> tuple[Any, ...]:
    return (
        rule.rule_version,
        rule.matched_at_utc,
        tuple((step, items.get(ref)) for step, ref in sorted(rule.bindings.items())),
    )


def anchor_table(
    version: Version, anchors: dict[int, set[int]]
) -> dict[tuple[Any, ...], tuple[frozenset[Any], frozenset[int], int]]:
    """identity -> (contents, runs anchored, first rule-match index)."""
    items = published_items(version)
    table: dict[tuple[Any, ...], tuple[frozenset[Any], frozenset[int], int]] = {}
    for position, rule in enumerate(version.incident.rule_matches):
        identity = match_identity(rule)
        contents, runs, first = table.get(identity, (frozenset(), frozenset(), position))
        table[identity] = (
            contents | {match_content(rule, items)},
            runs | {run for run, positions in anchors.items() if position in positions},
            first,
        )
    return table


def version_anchor_changes(
    versions: list[Version], anchors: list[dict[int, set[int]]]
) -> list[dict[str, Any]]:
    """Every earlier anchor that a later version lost, re-attributed or contradicted."""
    tables = [
        anchor_table(version, by_run)
        for version, by_run in zip(versions, anchors, strict=True)
    ]
    changes = []
    for i, earlier in enumerate(tables):
        for j in range(i + 1, len(tables)):
            later = tables[j]
            for identity, (contents, runs, position) in earlier.items():
                if not runs:
                    continue
                if identity not in later:
                    reason = ANCHOR_DISAPPEARED
                elif later[identity][0] != contents:
                    reason = ANCHOR_CONTRADICTED
                elif later[identity][1] != runs:
                    reason = ANCHOR_REPLACED
                else:
                    continue
                changes.append(
                    {
                        "incident_id": versions[i].incident.incident_id,
                        "earlier_version": versions[i].incident.incident_version,
                        "later_version": versions[j].incident.incident_version,
                        "rule_id": identity[0],
                        "earlier_rule_match_index": position,
                        "reason": reason,
                        "runs": sorted(runs),
                    }
                )
    return changes


def first_anchoring_version(
    versions: list[Version], anchors: list[dict[int, set[int]]], run: int
) -> int | None:
    for version, by_run in zip(versions, anchors, strict=True):
        if by_run.get(run):
            return version.incident.incident_version
    return None


# --- Identities (design rev 5, §2.1) -------------------------------------------------
#
# Observation, claim, detection and grouping identities are kept apart. Observation
# keys are only used to compare events whose event_ids differ (re-normalization);
# copied events must match by event_id and content exactly. Keys are never rounded.


def observation_key(event: HostEvent) -> tuple[Any, ...]:
    if event.event_type == "network_connect" and event.network is not None:
        discriminator: tuple[Any, ...] = tuple(sorted(network_tuple(event.network).items()))
    elif event.event_type == "file_access" and event.file is not None:
        discriminator = (event.file.path, event.file.operation)
    elif event.event_type in ("process_start", "process_exit"):
        discriminator = (event.pid, event.binary)
    elif event.event_type == "dns_query" and event.dns is not None:
        discriminator = (event.dns.query,)
    else:
        discriminator = ()
    return (
        event.process_instance_id,
        event.event_type,
        event.timestamp_utc,
        discriminator,
    )


def colliding_keys(incident: Incident) -> set[tuple[Any, ...]]:
    """Observation keys held by two or more different event IDs in one incident.
    Such a key is never used to merge or compare across incidents."""
    holders: dict[tuple[Any, ...], set[str]] = defaultdict(set)
    for item in incident.evidence:
        holders[observation_key(item.event)].add(item.event_id)
    return {key for key, ids in holders.items() if len(ids) > 1}


def detection_key(rule: RuleMatch, incident: Incident) -> tuple[Any, ...] | None:
    """(rule, version, matched_at, multiset of bound observation keys); None when a bound
    event is missing or its key collides, so the match is never treated as a copy."""
    events = {item.event_id: item.event for item in incident.evidence}
    collisions = colliding_keys(incident)
    keys = []
    for ref in rule.bindings.values():
        event = events.get(ref)
        if event is None or observation_key(event) in collisions:
            return None
        keys.append(observation_key(event))
    return (
        rule.rule_id,
        rule.rule_version,
        rule.matched_at_utc,
        tuple(sorted(keys, key=repr)),
    )


# --- Links (design rev 5, §2.3) --------------------------------------------------------

RELATED_INCIDENT_NOT_SUPPLIED = "RELATED_INCIDENT_NOT_SUPPLIED"
MULTIPLE_RELATED_INCIDENTS = "MULTIPLE_RELATED_INCIDENTS"
RELATED_INCIDENT_CYCLE = "RELATED_INCIDENT_CYCLE"
RELATED_INCIDENT_ENDPOINT_MISMATCH = "RELATED_INCIDENT_ENDPOINT_MISMATCH"
RELATED_INCIDENT_LINK_CHANGED = "RELATED_INCIDENT_LINK_CHANGED"
RELATED_INCIDENT_BRANCH = "RELATED_INCIDENT_BRANCH"


def link_unchanged_across_versions(versions: list[Version]) -> bool:
    """PROVISIONAL until Anas confirms (design rev 5 §2.3 condition 5, "immutable
    predecessor"): every supplied version of the successor carries the same
    related_incident_ids, so `[]` followed by `[P]` makes the link unusable.
    Change only this function if the rule changes."""
    return len({tuple(version.incident.related_incident_ids) for version in versions}) == 1


def build_links(
    groups: dict[str, list[Version]],
) -> tuple[dict[str, str], dict[str, Any] | None]:
    """Usable links successor -> predecessor, and the report's `incident_links` section
    (None when no supplied version names a related incident). Link order is the link
    direction alone; detection times are not consulted (rev 5)."""
    if not any(
        version.incident.related_incident_ids
        for versions in groups.values()
        for version in versions
    ):
        return {}, None
    latest = {key: versions[-1].incident for key, versions in groups.items()}
    entries: dict[str, dict[str, Any]] = {}
    candidate: dict[str, str] = {}
    for key, incident in latest.items():
        related = list(incident.related_incident_ids)
        unchanged = link_unchanged_across_versions(groups[key])
        if not related and unchanged:
            continue
        problem = None
        if not unchanged:
            problem = RELATED_INCIDENT_LINK_CHANGED
        elif len(related) > 1:
            problem = MULTIPLE_RELATED_INCIDENTS
        elif related[0] == key:
            problem = RELATED_INCIDENT_CYCLE
        elif related[0] not in latest:
            problem = RELATED_INCIDENT_NOT_SUPPLIED
        elif (
            latest[related[0]].endpoint_id != incident.endpoint_id
            or latest[related[0]].os != incident.os
        ):
            problem = RELATED_INCIDENT_ENDPOINT_MISMATCH
        entries[key] = {"incident_id": key, "related_incident_ids": related}
        if problem:
            entries[key]["diagnostic"] = problem
        else:
            candidate[key] = related[0]
    on_cycle: set[str] = set()
    for start in candidate:
        path, node = [], start
        while node in candidate and node not in path:
            path.append(node)
            node = candidate[node]
        if node in path:
            on_cycle.update(path[path.index(node):])
    for key in on_cycle:
        del candidate[key]
        entries[key]["diagnostic"] = RELATED_INCIDENT_CYCLE
    successors: dict[str, list[str]] = defaultdict(list)
    for successor, predecessor in sorted(candidate.items()):
        successors[predecessor].append(successor)
    for predecessor, children in successors.items():
        if len(children) > 1:
            for child in children:
                entries[child]["diagnostic"] = RELATED_INCIDENT_BRANCH
    for key, entry in entries.items():
        entry["usable"] = key in candidate
    return candidate, {"links": [entries[key] for key in sorted(entries)]}


def predecessors(key: str, links: dict[str, str]) -> list[str]:
    chain = []
    while key in links:
        key = links[key]
        chain.append(key)
    return chain


def chain_order(keys: list[str], links: dict[str, str]) -> list[str] | None:
    """The keys ordered predecessor-first if they all lie on one path, else None."""
    ordered = sorted(keys, key=lambda key: len(predecessors(key, links)))
    for earlier, later in zip(ordered, ordered[1:]):
        if earlier not in predecessors(later, links):
            return None
    return ordered


def path_between(first: str, last: str, links: dict[str, str]) -> list[str]:
    """Incidents strictly between `first` and its descendant `last` on the chain."""
    between = []
    for key in predecessors(last, links):
        if key == first:
            return list(reversed(between))
        between.append(key)
    return []
