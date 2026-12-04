"""M7 identity rules across incident versions (design m7-linked-incidents rev 5, §3 step 4).

An anchor is (rule match, run). Within one incident ID a rule match keeps its
identity across versions through its rule and its bound event IDs, because A4a
copies frozen evidence verbatim. A later version may add anchors; an earlier anchor
that disappears, now anchors other runs, or comes back with different content makes
every run that the incident ever anchored ambiguous.
"""

import json
from typing import Any

from nexus_contracts.models import RuleMatch
from pydantic import BaseModel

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
