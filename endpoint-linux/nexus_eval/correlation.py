"""Offline network-to-host correlation evaluation (docs/07 section 2.3).

Inputs are saved ServerIncidentViews (GET /incidents/{id}) and scenario manifests.
Run association is the one `compare.evaluate` computes; nothing here re-decides it.
The expected connections and their tuples come from the manifest only. The incident
is used to find the `connection_id` whose server correlation is read, and the gateway
record of a match is compared with the manifest, never with the incident.
"""

from collections import Counter
from datetime import datetime, timedelta
from ipaddress import ip_address
from typing import Any

from nexus_contracts import Correlation, GatewayConnection, HostConnection, Incident

from .compare import evaluate, fraction
from .inputs import (
    SINGLE_PROCESS_SCENARIOS,
    Connection,
    Run,
    Version,
    View,
    utc,
)
from .report import PROVENANCE, inline, metric, untrusted

REPORT_FORMAT_VERSION = "1.0"

# One outcome per expected manifest connection; the counts sum to `expected`.
MATCHED = "MATCHED"
AMBIGUOUS = "AMBIGUOUS"
ANALYST_PINNED = "ANALYST_PINNED"
PENDING = "PENDING"
UNMATCHED = "UNMATCHED"
NO_CORRELATION_ROW = "NO_CORRELATION_ROW"
CONNECTION_NOT_IN_INCIDENT = "CONNECTION_NOT_IN_INCIDENT"
CONNECTION_UNVERIFIED_IN_INCIDENT = "CONNECTION_UNVERIFIED_IN_INCIDENT"
CONNECTION_JOIN_AMBIGUOUS = "CONNECTION_JOIN_AMBIGUOUS"
CONNECTION_CLAIMED_BY_SEVERAL_RUNS = "CONNECTION_CLAIMED_BY_SEVERAL_RUNS"
MEMBER_VIEWS_DISAGREE = "MEMBER_VIEWS_DISAGREE"
GROUND_TRUTH_INCOMPLETE = "GROUND_TRUTH_INCOMPLETE"
VIEW_MISSING = "VIEW_MISSING"
RUN_NOT_ASSOCIATED = "RUN_NOT_ASSOCIATED"
OUTCOMES = (
    MATCHED,
    AMBIGUOUS,
    ANALYST_PINNED,
    PENDING,
    UNMATCHED,
    NO_CORRELATION_ROW,
    CONNECTION_NOT_IN_INCIDENT,
    CONNECTION_UNVERIFIED_IN_INCIDENT,
    CONNECTION_JOIN_AMBIGUOUS,
    CONNECTION_CLAIMED_BY_SEVERAL_RUNS,
    MEMBER_VIEWS_DISAGREE,
    GROUND_TRUTH_INCOMPLETE,
    VIEW_MISSING,
    RUN_NOT_ASSOCIATED,
)
STATE_OUTCOMES = {
    "ambiguous": AMBIGUOUS,
    "pending": PENDING,
    "unmatched": UNMATCHED,
}

# One verdict per automatic match in the associated incidents (precision).
AGREES = "AGREES"
TUPLE_DISAGREES = "TUPLE_DISAGREES"
TIME_OUTSIDE_TOLERANCE = "TIME_OUTSIDE_TOLERANCE"
TIME_DOES_NOT_IDENTIFY_OCCURRENCE = "TIME_DOES_NOT_IDENTIFY_OCCURRENCE"
GATEWAY_RECORD_MISSING_FROM_VIEW = "GATEWAY_RECORD_MISSING_FROM_VIEW"
GATEWAY_RECORD_DUPLICATED_IN_VIEW = "GATEWAY_RECORD_DUPLICATED_IN_VIEW"
MATCHED_WITHOUT_GATEWAY_ID = "MATCHED_WITHOUT_GATEWAY_ID"
MATCHED_NOT_IN_MANIFEST = "MATCHED_NOT_IN_MANIFEST"
# An automatic match uniquely tied to a refused, timed-out, error or unknown manifest
# attempt: a real attempt, not a wrong match. Counted on its own, outside precision.
MATCHED_UNSUCCESSFUL_ATTEMPT = "MATCHED_UNSUCCESSFUL_ATTEMPT"
# An automatic match that ties to no manifest connection and that did not take a
# manifest connection's gateway record: its gateway record belongs to none of the
# run's manifest connections (for example the run's DNS lookup), or it fits an
# expected connection that has no tied incident connection (probably that connection
# itself). Nothing can judge it, so it is outside both sides of precision.
MATCHED_NOT_JUDGED = "MATCHED_NOT_JUDGED"
# An automatic match tied to an expected connection whose join the evaluator could
# not resolve (CONNECTION_JOIN_AMBIGUOUS, CONNECTION_CLAIMED_BY_SEVERAL_RUNS,
# MEMBER_VIEWS_DISAGREE). It is in the manifest, so it is not an error; the
# evaluator cannot say which step it is, so it is outside both sides of precision.
MATCHED_JOIN_UNRESOLVED = "MATCHED_JOIN_UNRESOLVED"
# Other categories of connections left out of the metrics (listed with their state).
ANALYST_PIN_NOT_IN_MANIFEST = "ANALYST_PIN_NOT_IN_MANIFEST"
NOT_MATCHED_NOT_IN_MANIFEST = "NOT_MATCHED_NOT_IN_MANIFEST"
NOT_ESTABLISHED_ATTEMPT = "NOT_ESTABLISHED_ATTEMPT"
OUTSIDE_CATEGORIES = (
    MATCHED_NOT_JUDGED,
    MATCHED_JOIN_UNRESOLVED,
    MATCHED_UNSUCCESSFUL_ATTEMPT,
    ANALYST_PIN_NOT_IN_MANIFEST,
    NOT_MATCHED_NOT_IN_MANIFEST,
    NOT_ESTABLISHED_ATTEMPT,
)
VERDICTS = (
    AGREES,
    TUPLE_DISAGREES,
    TIME_OUTSIDE_TOLERANCE,
    TIME_DOES_NOT_IDENTIFY_OCCURRENCE,
    GATEWAY_RECORD_MISSING_FROM_VIEW,
    GATEWAY_RECORD_DUPLICATED_IN_VIEW,
    MATCHED_WITHOUT_GATEWAY_ID,
    MATCHED_NOT_IN_MANIFEST,
)

TUPLE_FIELDS = ("protocol", "direction", "src_ip", "src_port", "dst_ip", "dst_port")
NOT_MEASURED = {"status": "NOT_MEASURED"}
LIMITATIONS = [
    "Offline comparison of saved server views with manifests; not a live measurement.",
    (
        "A view shows the incident version current when it was saved. Save it after the "
        "incident stops growing and no correlation is pending."
    ),
    "Pending time and end-to-end latency are not measured.",
    (
        "Manifest times are endpoint wall-clock and gateway times are gateway wall-clock. "
        "No clock correction is applied; clock_offset_applied_ms is printed as recorded."
    ),
    "Refused, timed-out, error and unknown attempts are listed, never counted.",
    "Analyst pins are listed and treated as ambiguous; they are never automatic matches.",
    "Noise is not evaluated.",
    "Port reuse was tested with synthetic data only, not in the lab.",
    (
        "If two linked incidents hold the same connection and only one copy ties to the "
        "manifest step, the other copy counts as a precision error (synthetic data only)."
    ),
]


def is_pin(correlation: Correlation) -> bool:
    return correlation.state == "matched" and correlation.basis == "inferred"


def norm(field: str, value: Any) -> Any:
    return str(ip_address(value)) if field.endswith("_ip") else value


def manifest_tuple(step: Connection) -> dict[str, Any]:
    return {field: getattr(step, field) for field in TUPLE_FIELDS}


def host_tuple(conn: HostConnection) -> dict[str, Any]:
    return {field: norm(field, getattr(conn, field)) for field in TUPLE_FIELDS}


def gateway_tuple(gateway: GatewayConnection, direction: str) -> dict[str, Any]:
    """The gateway record as host fields (docs/02 section 5.1: original direction is
    initiator to responder, so an inbound host connection is the reverse)."""
    near = ("src", "dst") if direction == "outbound" else ("dst", "src")
    return {
        "protocol": gateway.protocol,
        "direction": direction,
        f"{near[0]}_ip": norm("ip", gateway.orig_src_ip),
        f"{near[0]}_port": gateway.orig_src_port,
        f"{near[1]}_ip": norm("ip", gateway.orig_dst_ip),
        f"{near[1]}_port": gateway.orig_dst_port,
    }


def iso(moment: datetime) -> str:
    return moment.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def expected_connections(
    run: Run,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Expected rows (connections the manifest observed as established) and the
    separately listed attempts that were not established."""
    manifest = run.manifest
    single = manifest.scenario in SINGLE_PROCESS_SCENARIOS
    rows: list[dict[str, Any]] = []
    for index, step in enumerate(manifest.steps):
        if not isinstance(step, Connection):
            continue
        lo, hi = manifest.bounds(step)
        row: dict[str, Any] = {
            "key": f"steps/{index}",
            "manifest_step": index,
            "manifest_tuple": {k: v for k, v in manifest_tuple(step).items() if v},
            "bounds": {"start_utc": iso(lo), "end_utc": iso(hi)},
        }
        missing = [field for field in TUPLE_FIELDS if getattr(step, field) is None]
        if single and (step.start_utc is None or step.end_utc is None):
            missing.append("explicit bounds")
        if missing:
            row["ground_truth_gap"] = "missing " + ", ".join(missing)
        elif not single and step.http_status != 200:
            # L1 rule (Omar, 2026-12-25): curl with HTTP 200 counts as established.
            row["ground_truth_gap"] = "ESTABLISHMENT_NOT_CONFIRMED: no HTTP 200"
        rows.append(row)
    outcomes: Counter[str] = Counter()
    listed = []
    for index, attempt in enumerate(manifest.attempts):
        if attempt.outcome == "established":
            if attempt.connection_step is None:
                rows.append(
                    {
                        "key": f"attempts/{index}",
                        "manifest_attempt": index,
                        "target": attempt.target.model_dump(),
                        "bounds": {
                            "start_utc": attempt.start_utc,
                            "end_utc": attempt.end_utc,
                        },
                        "ground_truth_gap": "established attempt without a socket observation",
                    }
                )
            continue
        outcomes[attempt.outcome] += 1
        listed.append(
            {
                "manifest_attempt": index,
                "outcome": attempt.outcome,
                "target": attempt.target.model_dump(),
                "start_utc": attempt.start_utc,
                "end_utc": attempt.end_utc,
            }
        )
    return rows, {"counts": dict(sorted(outcomes.items())), "attempts": listed}


class IncidentIndex:
    """One associated incident version and its saved view."""

    def __init__(self, view: View) -> None:
        self.view = view
        self.incident: Incident = view.view.incident
        server = view.view.server
        self.correlations = {c.connection_id: c for c in server.correlations}
        self.gateways: dict[str, list[GatewayConnection]] = {}
        for item in server.network_evidence:
            gateway = item.gateway_connection
            self.gateways.setdefault(gateway.gateway_connection_id, []).append(gateway)
        self.connections = {c.connection_id: c for c in self.incident.connections}

    def ref(self) -> dict[str, Any]:
        server = self.view.view.server
        out: dict[str, Any] = {
            "incident_id": self.incident.incident_id,
            "version": self.incident.incident_version,
            "view": {"file": self.view.file, "index": self.view.index},
            "received_at_utc": server.received_at_utc,
        }
        updates = [c.updated_utc for c in server.correlations if c.updated_utc]
        if updates:
            out["latest_correlation_update_utc"] = max(updates, key=utc)
        if server.clock_offset_applied_ms is not None:
            out["clock_offset_applied_ms"] = server.clock_offset_applied_ms
        return out


def tie_candidates(
    run: Run,
    row: dict[str, Any],
    identities: dict[int, str],
    index: IncidentIndex,
) -> tuple[list[str], str]:
    """Incident connections of this view that are the manifest step's occurrence:
    the M7-verified owner process, the full manifest tuple, and a first-seen time in
    the step's exact window (both endpoint clock, as in compare.timed_steps)."""
    step = run.manifest.steps[row["manifest_step"]]
    expected = manifest_tuple(step)
    same_tuple = [c for c in index.incident.connections if host_tuple(c) == expected]
    owner = identities.get(run.activity_owners[row["manifest_step"]])
    if owner is None:
        return [], "the owning process was not verified in the incident"
    lo, hi = run.manifest.bounds(step)
    tied = [
        c.connection_id
        for c in same_tuple
        if c.process_instance_id == owner and lo <= utc(c.first_seen_utc) <= hi
    ]
    if tied:
        return tied, ""
    if same_tuple:
        return (
            [],
            "a connection with this tuple is in the incident, but not of the verified process inside the step window",
        )
    return [], ""


def precision_verdict(
    run: Run,
    row: dict[str, Any],
    correlation: Correlation,
    index: IncidentIndex,
    tolerance: timedelta,
    same_tuple_steps: list[int],
) -> dict[str, Any]:
    gateway_id = correlation.gateway_connection_id
    if not gateway_id:
        return {"verdict": MATCHED_WITHOUT_GATEWAY_ID}
    found = index.gateways.get(gateway_id, [])
    if not found:
        return {"verdict": GATEWAY_RECORD_MISSING_FROM_VIEW}
    if len(found) > 1:
        return {"verdict": GATEWAY_RECORD_DUPLICATED_IN_VIEW}
    gateway = found[0]
    step = run.manifest.steps[row["manifest_step"]]
    expected = manifest_tuple(step)
    reported = gateway_tuple(gateway, step.direction)
    out: dict[str, Any] = {
        "gateway_tuple": reported,
        "gateway_first_seen_utc": gateway.first_seen_utc,
    }
    if gateway.scope != "routed":
        out["gateway_scope"] = gateway.scope
    if gateway.src_endpoint_id and gateway.src_endpoint_id != run.manifest.endpoint_id:
        out["gateway_src_endpoint_id"] = gateway.src_endpoint_id
    differing = [f for f in TUPLE_FIELDS if reported[f] != expected[f]]
    if differing:
        return out | {"verdict": TUPLE_DISAGREES, "differing_fields": differing}
    seen = utc(gateway.first_seen_utc)
    lo, hi = run.manifest.bounds(step)
    if seen < lo - tolerance or seen > hi + tolerance:
        nearest = lo if seen < lo else hi
        delta = round((seen - nearest).total_seconds() * 1000)
        return out | {"verdict": TIME_OUTSIDE_TOLERANCE, "delta_ms": delta}
    for other in same_tuple_steps:
        olo, ohi = run.manifest.bounds(run.manifest.steps[other])
        if olo - tolerance <= seen <= ohi + tolerance:
            return out | {
                "verdict": TIME_DOES_NOT_IDENTIFY_OCCURRENCE,
                "also_fits_manifest_step": other,
            }
    return out | {"verdict": AGREES}


def correlation_ref(correlation: Correlation) -> dict[str, Any]:
    out: dict[str, Any] = {"state": correlation.state}
    if correlation.gateway_connection_id:
        out["gateway_connection_id"] = correlation.gateway_connection_id
    if correlation.basis:
        out["basis"] = correlation.basis
    if correlation.candidates:
        out["candidates"] = [
            c.get("gateway_connection_id") for c in correlation.candidates
        ]
    if correlation.note:
        out["note"] = untrusted(correlation.note)
    return out


def figures(
    expected: list[dict[str, Any]],
    precision_rows: list[dict[str, Any]],
    unsuccessful: int,
    not_judged: int,
    join_unresolved: int,
    join_credited: int,
) -> dict[str, Any]:
    outcomes = Counter(row["outcome"] for row in expected)
    verdicts = Counter(row["verdict"] for row in precision_rows)
    total = len(expected)
    return {
        "expected": total,
        "outcomes": {code: outcomes[code] for code in OUTCOMES},
        "precision_verdicts": {code: verdicts[code] for code in VERDICTS},
        "matched_unsuccessful_attempts": unsuccessful,
        "matched_not_judged": not_judged,
        "matched_join_unresolved": join_unresolved,
        "matched_join_unresolved_gateway_credited": join_credited,
        "coverage": fraction(outcomes[MATCHED], total),
        "precision": fraction(verdicts[AGREES], len(precision_rows)),
        "ambiguity_rate": fraction(
            outcomes[AMBIGUOUS] + outcomes[ANALYST_PINNED], total
        ),
    }


def spread(values: list[float | None]) -> dict[str, Any]:
    known = [v for v in values if v is not None]
    out: dict[str, Any] = {
        "runs_with_value": len(known),
        "runs_without_value": len(values) - len(known),
    }
    if known:
        out |= {"mean": sum(known) / len(known), "min": min(known), "max": max(known)}
    return out


def aggregate(runs: list[dict[str, Any]], items: dict[str, Any]) -> dict[str, Any]:
    """Pooled figures over runs, deduplicated by key, plus the per-run spread."""
    expected = {
        (run["manifest"]["name"], row["key"]): row
        for run in runs
        for row in run["expected"]
    }
    precision = {
        key: items["precision"][key] for run in runs for key in run["_precision_keys"]
    }
    unsuccessful = {
        (entry["incident_id"], entry["connection_id"])
        for run in runs
        for entry in run["matched_unsuccessful_attempts"]
    }
    # A connection judged in one run and left out in another counts once, as judged.
    judged = {tuple(key.rsplit("/", 1)) for key in precision}
    join_entries = {
        (entry["incident_id"], entry["connection_id"]): entry
        for run in runs
        for entry in run["matched_join_unresolved"]
    }
    join_unresolved = set(join_entries) - judged
    join_credited = {
        pair for pair in join_unresolved if "gateway_note" in join_entries[pair]
    }
    not_judged = (
        {
            (entry["incident_id"], entry["connection_id"])
            for run in runs
            for entry in run["matched_not_judged"]
        }
        - judged
        - join_unresolved
    )
    out = {"runs": len(runs)} | figures(
        list(expected.values()),
        list(precision.values()),
        len(unsuccessful),
        len(not_judged),
        len(join_unresolved),
        len(join_credited),
    )
    out["per_run"] = {
        name: spread([run["figures"][name]["value"] for run in runs])
        for name in ("coverage", "precision", "ambiguity_rate")
    }
    outside: dict[str, Counter[str]] = {code: Counter() for code in OUTSIDE_CATEGORIES}
    seen_outside: set[tuple[Any, ...]] = set()
    for run in runs:
        for entry in run["outside_metrics"]["connections"]:
            identity = (
                (entry["incident_id"], entry["connection_id"])
                if "connection_id" in entry
                else (run["manifest"]["name"], entry["manifest_attempt"])
            )
            if identity in seen_outside or (
                entry["category"] in (MATCHED_NOT_JUDGED, MATCHED_JOIN_UNRESOLVED)
                and identity in judged
            ):
                continue
            seen_outside.add(identity)
            outside[entry["category"]][entry["state"]] += 1
    out["outside_metrics"] = {
        code: dict(sorted(c.items())) for code, c in outside.items()
    }
    out["not_established_attempts"] = dict(
        sorted(
            sum(
                (Counter(run["not_established_attempts"]["counts"]) for run in runs),
                Counter(),
            ).items()
        )
    )
    return out


def attempt_ties(
    run: Run,
    identities: dict[int, str],
    members: list[str],
    by_id: dict[str, "IncidentIndex"],
) -> tuple[dict[tuple[str, str], list[int]], dict[int, list[tuple[str, str]]]]:
    """Incident connections that fit an unsuccessful manifest attempt: the attempt's
    verified process, its destination IP and port, and a first-seen time inside the
    attempt window. Returned both ways, so a caller can require a unique tie."""
    manifest = run.manifest
    by_connection: dict[tuple[str, str], list[int]] = {}
    by_attempt: dict[int, list[tuple[str, str]]] = {}
    for index, attempt in enumerate(manifest.attempts):
        if attempt.outcome == "established":
            continue
        lo, hi = manifest.bounds(attempt)
        owners = [
            step
            for step, process in run.processes.items()
            if process.pid == attempt.pid
            and manifest.bounds(process)[0] <= lo
            and hi <= manifest.bounds(process)[1]
        ]
        if len(owners) != 1 or owners[0] not in identities:
            continue
        owner = identities[owners[0]]
        target = (norm("ip", attempt.target.dst_ip), attempt.target.dst_port)
        for key in members:
            for conn in by_id[key].incident.connections:
                if (
                    conn.process_instance_id == owner
                    and (norm("ip", conn.dst_ip), conn.dst_port) == target
                    and lo <= utc(conn.first_seen_utc) <= hi
                ):
                    pair = (key, conn.connection_id)
                    by_connection.setdefault(pair, []).append(index)
                    by_attempt.setdefault(index, []).append(pair)
    return by_connection, by_attempt


def unique_gateway(
    index: "IncidentIndex", correlation: Correlation
) -> GatewayConnection | None:
    found = index.gateways.get(correlation.gateway_connection_id or "", [])
    return found[0] if len(found) == 1 else None


def gateway_belongs(
    run: Run,
    result: dict[str, Any],
    index: "IncidentIndex",
    correlation: Correlation,
    tolerance: timedelta,
) -> tuple[bool, str, list[str]]:
    """Whether an untied match took a manifest connection's gateway record of this
    run: (judged, reason, expected keys its gateway record fits). It did if its
    gateway id is the one credited to a MATCHED row, or if its gateway record has the
    full tuple of an expected connection, with a first-seen time inside that window
    +- tolerance, and that connection has its own tied incident connection (one or
    several). If the fitting connections have no tied incident connection, the match
    is probably that connection itself, which the evaluator could not tie: not
    judged."""
    gateway_id = correlation.gateway_connection_id
    for item in result["expected"]:
        if (
            item["outcome"] == MATCHED
            and gateway_id
            and item["correlation"].get("gateway_connection_id") == gateway_id
        ):
            return (
                True,
                f"its gateway record {gateway_id} is the one credited to {item['key']}",
                [],
            )
    gateway = unique_gateway(index, correlation)
    if gateway is None:
        return False, "", []
    seen = utc(gateway.first_seen_utc)
    fits: list[dict[str, Any]] = []
    for item in result["expected"]:
        if "manifest_step" not in item:
            continue
        step = run.manifest.steps[item["manifest_step"]]
        if any(getattr(step, field) is None for field in TUPLE_FIELDS):
            continue
        lo, hi = run.manifest.bounds(step)
        if (
            gateway_tuple(gateway, step.direction) == manifest_tuple(step)
            and lo - tolerance <= seen <= hi + tolerance
        ):
            fits.append(item)
    keys = [item["key"] for item in fits]
    for item in fits:
        if any(item["_ties"].values()):
            return (
                True,
                f"its gateway record has the tuple of {item['key']} within the tolerance",
                keys,
            )
    if not fits:
        return False, "", []
    names = ", ".join(keys)
    reason = (
        f"its gateway record has the tuple of {names} within the tolerance, but no "
        f"incident connection is tied to {names}: probably that connection itself, "
        "which the evaluator could not tie"
    )
    gaps = [item["key"] for item in fits if "ground_truth_gap" in item]
    if gaps:
        reason += f" (incomplete ground truth: {', '.join(gaps)})"
    return False, reason, keys


def outside_counts(outside: list[dict[str, Any]]) -> dict[str, dict[str, int]]:
    counts: dict[str, Counter[str]] = {code: Counter() for code in OUTSIDE_CATEGORIES}
    for entry in outside:
        counts[entry["category"]][entry["state"]] += 1
    return {code: dict(sorted(c.items())) for code, c in counts.items()}


def run_attempt_outcome(result: dict[str, Any], index: int) -> str:
    return next(
        a["outcome"]
        for a in result["not_established_attempts"]["attempts"]
        if a["manifest_attempt"] == index
    )


def evaluate_correlation(
    runs: list[Run],
    views: list[View],
    sources: list[dict[str, object]],
    manifest_sources: list[dict[str, str]],
    provenance: str,
    tolerance_seconds: float,
) -> dict[str, Any]:
    tolerance = timedelta(seconds=tolerance_seconds)
    groups = {
        v.view.incident.incident_id: [Version(v.view.incident, [v.input_index])]
        for v in views
    }
    by_id = {v.view.incident.incident_id: IncidentIndex(v) for v in views}
    association = evaluate(runs, groups, {"name": "views", "sha256": ""}, provenance)[
        "runs"
    ]

    # Pass 1: expected rows, run status, and step-to-connection ties per member.
    results: list[dict[str, Any]] = []
    ties: dict[tuple[str, str], list[tuple[int, str]]] = {}
    for position, (run, row) in enumerate(zip(runs, association, strict=True)):
        expected, attempts = expected_connections(run)
        if row["status"] == "EVALUATED":
            members = [
                m["incident_id"] for m in row.get("member_incidents", [row["incident"]])
            ]
            status = "EVALUATED"
        else:
            members = []
            status = (
                VIEW_MISSING
                if row["status"] == "MISSING_INCIDENT"
                else RUN_NOT_ASSOCIATED
            )
        identities = {
            p["manifest_step"]: p["process_instance_id"]
            for p in row["processes"]
            if p["classification"] == "VERIFIED"
        }
        for item in expected:
            item["_ties"] = {}
            if status != "EVALUATED" or "ground_truth_gap" in item:
                continue
            reasons = []
            for key in members:
                tied, reason = tie_candidates(run, item, identities, by_id[key])
                item["_ties"][key] = tied
                for connection_id in tied:
                    ties.setdefault((key, connection_id), []).append(
                        (position, item["key"])
                    )
                if reason:
                    reasons.append(reason)
            item["_reason"] = reasons[0] if reasons else ""
        result: dict[str, Any] = {
            "scenario": run.manifest.scenario,
            "endpoint_id": run.manifest.endpoint_id,
            "start_utc": run.manifest.start_utc,
            "end_utc": run.manifest.end_utc,
            "manifest": run.source,
            "status": status,
            "association": {
                "compare_status": row["status"],
                "diagnostics": row["diagnostics"],
            },
            "incidents": [by_id[key].ref() for key in members],
            "expected": expected,
            "not_established_attempts": attempts,
            "_attempt_ties": attempt_ties(run, identities, members, by_id),
        }
        if row["status"] != "EVALUATED" and row.get("incident_candidates"):
            result["association"]["incident_candidates"] = [
                {"incident_id": c["incident_id"], "version": c["version"]}
                for c in row["incident_candidates"]
            ]
        results.append(result)

    # Pass 2: outcomes and precision verdicts.
    precision: dict[str, dict[str, Any]] = {}
    consumed: set[tuple[str, str]] = set()
    for position, (run, result) in enumerate(zip(runs, results, strict=True)):
        result["_precision_keys"] = []
        tuples = {
            item["manifest_step"]: tuple(sorted(item["manifest_tuple"].items()))
            for item in result["expected"]
            if "manifest_step" in item
        }
        for item in result["expected"]:
            outcome, detail = outcome_for(run, result, item, by_id, ties, position)
            item["outcome"] = outcome
            item.update(detail)
            if outcome != MATCHED:
                continue
            key, connection_id = item["incident_id"], item["connection_id"]
            index = by_id[key]
            same = [
                step
                for step, value in tuples.items()
                if value == tuples[item["manifest_step"]]
                and step != item["manifest_step"]
            ]
            verdict = precision_verdict(
                run, item, index.correlations[connection_id], index, tolerance, same
            )
            item["precision"] = verdict
            pkey = f"{key}/{connection_id}"
            precision[pkey] = verdict
            result["_precision_keys"].append(pkey)
            consumed.update((k, c) for k, c in item.get("_member_matches", []))
            consumed.add((key, connection_id))

    # Gateway records credited to MATCHED rows, for the note on unresolved joins.
    credited: dict[str, list[str]] = {}
    for result in results:
        for item in result["expected"]:
            gateway_id = item.get("correlation", {}).get("gateway_connection_id")
            if item["outcome"] == MATCHED and gateway_id:
                credited.setdefault(gateway_id, []).append(
                    f"{result['manifest']['name']} {item['key']} "
                    f"({item['incident_id']} {item['connection_id']})"
                )

    # Pass 3: every connection of the associated incidents that no expected row
    # credited: judged against precision, or listed outside the metrics with its state.
    for run, result in zip(runs, results, strict=True):
        extras, pins, unsuccessful, not_judged, outside = [], [], [], [], []
        join_unresolved: list[dict[str, Any]] = []
        by_connection, by_attempt = result.pop("_attempt_ties")
        tied_here = {
            (key, connection_id)
            for item in result["expected"]
            for key, tied in item["_ties"].items()
            for connection_id in tied
        }
        for ref in result["incidents"]:
            key = ref["incident_id"]
            index = by_id[key]
            for connection_id in sorted({*index.correlations, *index.connections}):
                correlation = index.correlations.get(connection_id)
                entry: dict[str, Any] = {
                    "incident_id": key,
                    "connection_id": connection_id,
                }
                if correlation is not None:
                    entry |= correlation_ref(correlation)
                else:
                    entry["state"] = "no correlation row"
                host = index.connections.get(connection_id)
                if host is not None:
                    entry["incident_tuple"] = host_tuple(host)
                else:
                    entry["reason"] = "the incident holds no connection with this id"
                pair = (key, connection_id)
                if correlation is None or correlation.state != "matched":
                    if pair not in tied_here:
                        outside.append(
                            entry | {"category": NOT_MATCHED_NOT_IN_MANIFEST}
                        )
                    continue
                if is_pin(correlation):
                    tied = ties.get(pair, [])
                    entry["tied_to"] = [step for _, step in tied]
                    pins.append(entry)
                    if pair not in tied_here:
                        outside.append(
                            entry | {"category": ANALYST_PIN_NOT_IN_MANIFEST}
                        )
                    continue
                if pair in consumed:
                    continue
                tied = ties.get(pair, [])
                if tied:
                    # Tied to an expected connection but not credited: the evaluator
                    # could not resolve the join, so it is outside precision.
                    rows = sorted(
                        {
                            (
                                f"{results[p]['manifest']['name']} {s}",
                                next(
                                    r["outcome"]
                                    for r in results[p]["expected"]
                                    if r["key"] == s
                                ),
                            )
                            for p, s in tied
                        }
                    )
                    entry["tied_to"] = [name for name, _ in rows]
                    entry["join_outcomes"] = sorted({code for _, code in rows})
                    entry["reason"] = (
                        "tied to an expected connection whose join the evaluator "
                        "could not resolve: "
                        + ", ".join(f"{name} ({code})" for name, code in rows)
                    )
                    others = credited.get(correlation.gateway_connection_id or "")
                    if others:
                        entry["gateway_note"] = (
                            f"its gateway record {correlation.gateway_connection_id} "
                            f"is also the one credited to {'; '.join(others)}"
                        )
                    join_unresolved.append(entry)
                    outside.append(entry | {"category": MATCHED_JOIN_UNRESOLVED})
                    continue
                attempts = by_connection.get(pair, [])
                if len(attempts) == 1 and len(by_attempt[attempts[0]]) == 1:
                    entry["manifest_attempt"] = attempts[0]
                    entry["attempt_outcome"] = run_attempt_outcome(result, attempts[0])
                    unsuccessful.append(entry)
                    outside.append(entry | {"category": MATCHED_UNSUCCESSFUL_ATTEMPT})
                    continue
                if len(attempts) > 1:
                    entry["attempt_note"] = (
                        "fits several unsuccessful manifest attempts: "
                        + ", ".join(f"attempts/{a}" for a in attempts)
                    )
                elif attempts:
                    entry["attempt_note"] = (
                        f"attempts/{attempts[0]} (unsuccessful) fits several"
                        " incident connections"
                    )
                judged, reason, fits = gateway_belongs(
                    run, result, index, correlation, tolerance
                )
                if not judged:
                    entry.setdefault(
                        "reason",
                        reason
                        or "its gateway record belongs to no manifest connection of this run",
                    )
                    if fits:
                        entry["fits_expected"] = fits
                    gateway = unique_gateway(index, correlation)
                    if gateway is not None:
                        entry["gateway_tuple"] = gateway_tuple(gateway, "outbound")
                    not_judged.append(entry)
                    outside.append(entry | {"category": MATCHED_NOT_JUDGED})
                    continue
                entry["reason"] = reason
                pkey = f"{key}/{connection_id}"
                precision[pkey] = entry | {"verdict": MATCHED_NOT_IN_MANIFEST}
                result["_precision_keys"].append(pkey)
                extras.append(entry)
        result["matched_not_in_manifest"] = extras
        result["analyst_pins"] = pins
        result["matched_unsuccessful_attempts"] = unsuccessful
        result["matched_not_judged"] = not_judged
        result["matched_join_unresolved"] = join_unresolved
        outside += [
            {
                "category": NOT_ESTABLISHED_ATTEMPT,
                "state": attempt["outcome"],
                "manifest_attempt": attempt["manifest_attempt"],
                "target": attempt["target"],
            }
            for attempt in result["not_established_attempts"]["attempts"]
        ]
        result["outside_metrics"] = {
            "counts": outside_counts(outside),
            "connections": outside,
        }

    items = {"precision": precision}
    for result in results:
        result["figures"] = figures(
            result["expected"],
            [precision[k] for k in result["_precision_keys"]],
            len(result["matched_unsuccessful_attempts"]),
            len(result["matched_not_judged"]),
            len(result["matched_join_unresolved"]),
            sum("gateway_note" in e for e in result["matched_join_unresolved"]),
        )
    scenarios = {
        name: aggregate([r for r in results if r["scenario"] == name], items)
        for name in sorted({r["scenario"] for r in results})
    }
    total = aggregate(results, items)
    for result in results:
        result.pop("_precision_keys")
        for item in result["expected"]:
            for private in ("_ties", "_reason", "_member_matches"):
                item.pop(private, None)
    associated = {
        key for r in results for key in (i["incident_id"] for i in r["incidents"])
    }
    return {
        "report_kind": "correlation",
        "report_format_version": REPORT_FORMAT_VERSION,
        "status": (
            "COMPLETED"
            if all(r["status"] == "EVALUATED" for r in results)
            else "COMPLETED_WITH_UNRESOLVED_RUNS"
        ),
        "provenance": {"caller_declared": provenance, "acquisition_verified": False},
        "inputs": {"views": sources, "manifests": manifest_sources},
        "parameters": {"time_tolerance_seconds": tolerance_seconds},
        "pending_time": NOT_MEASURED,
        "end_to_end_latency": NOT_MEASURED,
        "runs": results,
        "scenarios": scenarios,
        "total": total,
        "unassigned_views": [
            by_id[key].ref() for key in sorted(by_id) if key not in associated
        ],
        "limitations": LIMITATIONS,
    }


def outcome_for(
    run: Run,
    result: dict[str, Any],
    item: dict[str, Any],
    by_id: dict[str, IncidentIndex],
    ties: dict[tuple[str, str], list[tuple[int, str]]],
    position: int,
) -> tuple[str, dict[str, Any]]:
    if result["status"] != "EVALUATED":
        return result["status"], {}
    if "ground_truth_gap" in item:
        return GROUND_TRUTH_INCOMPLETE, {}
    found: list[tuple[str, str]] = []
    for key, tied in item["_ties"].items():
        if len(tied) > 1:
            return CONNECTION_JOIN_AMBIGUOUS, {
                "reason": "several incident connections fit this manifest connection",
                "connection_ids": {key: tied},
            }
        found += [(key, connection_id) for connection_id in tied]
    if not found:
        if item["_reason"]:
            return CONNECTION_UNVERIFIED_IN_INCIDENT, {"reason": item["_reason"]}
        return CONNECTION_NOT_IN_INCIDENT, {}
    for key, connection_id in found:
        claims = ties[(key, connection_id)]
        if any(p != position for p, _ in claims):
            return CONNECTION_CLAIMED_BY_SEVERAL_RUNS, {
                "incident_id": key,
                "connection_id": connection_id,
            }
        if len(claims) > 1:
            return CONNECTION_JOIN_AMBIGUOUS, {
                "reason": "this incident connection fits several manifest connections",
                "incident_id": key,
                "connection_id": connection_id,
                "also_fits": [s for _, s in claims if s != item["key"]],
            }
    states = []
    for key, connection_id in found:
        correlation = by_id[key].correlations.get(connection_id)
        states.append(
            (
                key,
                connection_id,
                correlation,
                correlation_ref(correlation) if correlation else None,
            )
        )
    if len(states) > 1:
        decisions = {
            (c.state, c.basis == "inferred", c.gateway_connection_id) if c else None
            for _, _, c, _ in states
        }
        if len(decisions) > 1:
            return MEMBER_VIEWS_DISAGREE, {
                "members": [
                    {"incident_id": k, "connection_id": cid, "correlation": ref}
                    for k, cid, _, ref in states
                ]
            }
    key, connection_id, correlation, ref = states[0]
    detail: dict[str, Any] = {"incident_id": key, "connection_id": connection_id}
    if len(states) > 1:
        detail["_member_matches"] = [(k, cid) for k, cid, _, _ in states[1:]]
        detail["also_in_members"] = [k for k, _, _, _ in states[1:]]
    if correlation is None:
        return NO_CORRELATION_ROW, detail
    detail["correlation"] = ref
    if is_pin(correlation):
        return ANALYST_PINNED, detail
    if correlation.state == "matched":
        return MATCHED, detail
    return STATE_OUTCOMES[correlation.state], detail


# ---------------------------------------------------------------- Markdown

OUTCOME_COLUMNS = (
    ("Ambiguous", AMBIGUOUS),
    ("Pinned", ANALYST_PINNED),
    ("Pending", PENDING),
    ("Unmatched", UNMATCHED),
    ("No row", NO_CORRELATION_ROW),
    ("Not in incident", CONNECTION_NOT_IN_INCIDENT),
    ("Unverified", CONNECTION_UNVERIFIED_IN_INCIDENT),
    ("Join ambiguous", CONNECTION_JOIN_AMBIGUOUS),
    ("Several runs", CONNECTION_CLAIMED_BY_SEVERAL_RUNS),
    ("Members disagree", MEMBER_VIEWS_DISAGREE),
    ("GT incomplete", GROUND_TRUTH_INCOMPLETE),
    ("View missing", VIEW_MISSING),
    ("Not associated", RUN_NOT_ASSOCIATED),
)


def table_row(label: str, data: dict[str, Any]) -> str:
    outcomes = data["outcomes"]
    extra = data["precision_verdicts"][MATCHED_NOT_IN_MANIFEST]
    cells = [
        inline(label),
        str(data.get("runs", 1)),
        str(data["expected"]),
        str(outcomes[MATCHED]),
        metric(data["coverage"]),
        metric(data["precision"]),
        str(extra),
        str(data["matched_unsuccessful_attempts"]),
        str(data["matched_not_judged"]),
        str(data["matched_join_unresolved"]),
        metric(data["ambiguity_rate"]),
        *(str(outcomes[code]) for _, code in OUTCOME_COLUMNS),
        str(sum(data["not_established_attempts"].values())),
        "not measured",
    ]
    return "| " + " | ".join(cells) + " |"


def table_header() -> list[str]:
    names = [
        "Scenario",
        "Runs",
        "Expected",
        "Matched",
        "Coverage",
        "Precision (agree/judged automatic matches)",
        "Matched not in manifest",
        "Matched unsuccessful attempts",
        "Matched not judged",
        "Matched join unresolved",
        "Ambiguity rate (ambiguous+pinned)",
        *(name for name, _ in OUTCOME_COLUMNS),
        "Not-established attempts",
        "Latency",
    ]
    return ["| " + " | ".join(names) + " |", "|" + "---|" * len(names)]


def spread_text(data: dict[str, Any]) -> str:
    if not data["runs_with_value"]:
        return f"N/A (0 runs with a value, {data['runs_without_value']} without)"
    return (
        f"mean {data['mean']:.1%}, min {data['min']:.1%}, max {data['max']:.1%} "
        f"({data['runs_with_value']} runs with a value, {data['runs_without_value']} without)"
    )


def render_correlation(report: dict[str, Any]) -> str:
    provenance = report["provenance"]["caller_declared"]
    lines = [
        "# NEXUS network-to-host correlation evaluation",
        "",
        f"Report format {report['report_format_version']}. Status: `{report['status']}`.",
        "",
        (
            f"**Provenance: {provenance}.** {PROVENANCE[provenance]} "
            "Acquisition verified: no."
        ),
        "",
        (
            f"Time tolerance: ±{report['parameters']['time_tolerance_seconds']} s "
            "(stated by the caller). Pending time: not measured. End-to-end latency: "
            "not measured. No clock correction is applied."
        ),
        "",
        (
            "Coverage = matched / expected. Precision = automatic matches whose gateway "
            "record agrees with the manifest tuple and time / judged automatic matches in the "
            "associated incidents. An automatic match not credited to an expected "
            "connection counts against precision only if it took a manifest "
            "connection's gateway record: its gateway id is credited to a matched "
            "connection, or its gateway record fits an expected connection that has its "
            "own tied incident connection. Left out of precision: matches of "
            "unsuccessful manifest attempts, matches not judged (the gateway record "
            "belongs to no manifest connection of the run, or fits one with no tied "
            "incident connection) and matches tied to an expected connection whose join "
            "the evaluator could not resolve (join unresolved). Ambiguity rate = "
            "(ambiguous + analyst-pinned) / expected. N/A means a zero denominator."
        ),
        "",
        "## Summary",
        "",
        *table_header(),
    ]
    for name, data in report["scenarios"].items():
        lines.append(table_row(name, data))
    lines.append(table_row("Total", report["total"]))
    noted = [
        (name, data)
        for name, data in [*report["scenarios"].items(), ("Total", report["total"])]
        if data["matched_join_unresolved"]
    ]
    if noted:
        lines += ["", "Matched join unresolved (outside precision):", ""]
        lines += [
            f"- {inline(name)}: {data['matched_join_unresolved']}, "
            f"{data['matched_join_unresolved_gateway_credited']} with a gateway record "
            "credited to another connection"
            for name, data in noted
        ]
    lines += ["", "Per-run spread (runs with a value only):", ""]
    for name, data in [*report["scenarios"].items(), ("Total", report["total"])]:
        lines.append(f"- {inline(name)}:")
        for metric_name in ("coverage", "precision", "ambiguity_rate"):
            lines.append(
                f"  - {metric_name}: {spread_text(data['per_run'][metric_name])}"
            )
    for run in report["runs"]:
        lines += run_lines(run)
    if report["unassigned_views"]:
        lines += ["", "## Views not tied to any run", ""]
        for ref in report["unassigned_views"]:
            lines.append(
                f"- `{inline(ref['incident_id'])}` v{ref['version']} "
                f"({inline(ref['view']['file'])} index {ref['view']['index']})"
            )
    lines += ["", "## Inputs", ""]
    for source in report["inputs"]["views"]:
        lines.append(
            f"- view file {inline(source['name'])}: {source['views']} view(s), sha256 `{source['sha256']}`"
        )
    for source in report["inputs"]["manifests"]:
        lines.append(
            f"- manifest {inline(source['name'])}: sha256 `{source['sha256']}`"
        )
    lines += ["", "## Limitations", ""]
    lines += [f"- {text}" for text in report["limitations"]]
    return "\n".join(lines) + "\n"


def run_lines(run: dict[str, Any]) -> list[str]:
    name = run["manifest"]["name"]
    lines = [
        "",
        f"## Run {inline(name)} ({inline(run['scenario'])})",
        "",
        f"Status: `{run['status']}` (compare: `{run['association']['compare_status']}`"
        + (
            f"; {', '.join(run['association']['diagnostics'])}"
            if run["association"]["diagnostics"]
            else ""
        )
        + ").",
        "",
    ]
    for ref in run["incidents"]:
        text = (
            f"- incident `{inline(ref['incident_id'])}` v{ref['version']} from "
            f"{inline(ref['view']['file'])} index {ref['view']['index']}; "
            f"received {ref['received_at_utc']}"
        )
        if "latest_correlation_update_utc" in ref:
            text += (
                f"; latest correlation update {ref['latest_correlation_update_utc']}"
            )
        if "clock_offset_applied_ms" in ref:
            text += f"; clock_offset_applied_ms {ref['clock_offset_applied_ms']} (printed, not applied)"
        lines.append(text)
    figures_ = run["figures"]
    lines += [
        "",
        (
            f"Expected {figures_['expected']}; coverage {metric(figures_['coverage'])}; "
            f"precision {metric(figures_['precision'])}; ambiguity rate "
            f"{metric(figures_['ambiguity_rate'])}."
        ),
    ]
    counts = ", ".join(f"{code} {n}" for code, n in figures_["outcomes"].items() if n)
    lines.append(f"Outcomes: {counts or 'none'}.")
    verdicts = ", ".join(
        f"{code} {n}" for code, n in figures_["precision_verdicts"].items() if n
    )
    lines.append(f"Precision verdicts: {verdicts or 'none'}.")
    shown = [
        row
        for row in run["expected"]
        if row["outcome"] != MATCHED or row["precision"]["verdict"] != AGREES
    ]
    if shown:
        lines += [
            "",
            "| Manifest | Tuple | Outcome | Connection | Detail |",
            "|---|---|---|---|---|",
        ]
        for row in shown:
            lines.append(
                "| "
                + " | ".join(
                    [
                        inline(row["key"]),
                        inline(
                            tuple_text(
                                row.get("manifest_tuple") or row.get("target", {})
                            )
                        ),
                        row["outcome"],
                        inline(row.get("connection_id", "")),
                        inline(detail_text(row)),
                    ]
                )
                + " |"
            )
    if run["matched_not_in_manifest"]:
        lines += [
            "",
            "Automatic matches not in the manifest (counted in precision, not as correct):",
            "",
        ]
        for entry in run["matched_not_in_manifest"]:
            lines.append(
                f"- `{inline(entry['incident_id'])}` {inline(entry['connection_id'])} "
                f"{inline(tuple_text(entry.get('incident_tuple', {})))}: {inline(entry['reason'])}"
            )
    if run["analyst_pins"]:
        lines += [
            "",
            "Analyst pins (listed separately, treated as ambiguous, never automatic matches):",
            "",
        ]
        for entry in run["analyst_pins"]:
            lines.append(
                f"- `{inline(entry['incident_id'])}` {inline(entry['connection_id'])} "
                f"-> {inline(entry.get('gateway_connection_id', ''))}; tied to "
                f"{inline(', '.join(entry['tied_to']) or 'no expected connection')}"
            )
    if run["matched_unsuccessful_attempts"]:
        lines += [
            "",
            "Automatic matches of unsuccessful manifest attempts (a real attempt; not counted in precision):",
            "",
        ]
        for entry in run["matched_unsuccessful_attempts"]:
            lines.append(
                f"- `{inline(entry['incident_id'])}` {inline(entry['connection_id'])} "
                f"{inline(tuple_text(entry.get('incident_tuple', {})))}: "
                f"attempts/{entry['manifest_attempt']} ({entry['attempt_outcome']})"
            )
    if run["matched_join_unresolved"]:
        unresolved = run["matched_join_unresolved"]
        credited = sum("gateway_note" in entry for entry in unresolved)
        lines += [
            "",
            (
                "Automatic matches tied to an expected connection whose join the "
                "evaluator could not resolve (MATCHED_JOIN_UNRESOLVED; not counted in "
                f"precision): {len(unresolved)}, {credited} with a gateway record "
                "credited to another connection."
            ),
            "",
        ]
        for entry in unresolved:
            lines.append(
                f"- `{inline(entry['incident_id'])}` {inline(entry['connection_id'])} "
                f"{inline(tuple_text(entry.get('incident_tuple', {})))}: {inline(entry['reason'])}"
                + (
                    f". Note: {inline(entry['gateway_note'])}"
                    if "gateway_note" in entry
                    else ""
                )
            )
    if run["matched_not_judged"]:
        lines += [
            "",
            "Automatic matches not judged (not counted in precision):",
            "",
        ]
        for entry in run["matched_not_judged"]:
            shown = entry.get("gateway_tuple") or entry.get("incident_tuple", {})
            lines.append(
                f"- `{inline(entry['incident_id'])}` {inline(entry['connection_id'])} "
                f"{inline(tuple_text(shown))}: {inline(entry['reason'])}"
                + (
                    f" ({inline(entry['attempt_note'])})"
                    if "attempt_note" in entry
                    else ""
                )
            )
    counts = run["outside_metrics"]["counts"]
    rows = [
        (code, state, n)
        for code, states in counts.items()
        for state, n in states.items()
    ]
    if rows:
        lines += [
            "",
            "Connections and attempts left out of the metrics:",
            "",
            "| Category | State | Count |",
            "|---|---|---|",
        ]
        lines += [f"| {code} | {inline(state)} | {n} |" for code, state, n in rows]
        unlisted = [
            entry
            for entry in run["outside_metrics"]["connections"]
            if entry["category"]
            in (NOT_MATCHED_NOT_IN_MANIFEST, ANALYST_PIN_NOT_IN_MANIFEST)
        ]
        if unlisted:
            lines.append("")
        for entry in unlisted:
            lines.append(
                f"- {entry['category']}: `{inline(entry['incident_id'])}` "
                f"{inline(entry['connection_id'])} "
                f"{inline(tuple_text(entry.get('incident_tuple', {})))}, state "
                f"{inline(entry['state'])}"
            )
    attempts = run["not_established_attempts"]
    if attempts["attempts"]:
        counts = ", ".join(f"{k} {v}" for k, v in attempts["counts"].items())
        lines += ["", f"Not-established attempts (not counted): {counts}.", ""]
        for attempt in attempts["attempts"]:
            target = attempt["target"]
            lines.append(
                f"- attempts/{attempt['manifest_attempt']}: {attempt['outcome']} to "
                f"{inline(target['dst_ip'])}:{target['dst_port']}, {attempt['start_utc']} to {attempt['end_utc']}"
            )
    return lines


def tuple_text(values: dict[str, Any]) -> str:
    if "src_ip" in values or "dst_ip" in values:
        return (
            f"{values.get('protocol', '?')} {values.get('src_ip', '?')}:{values.get('src_port', '?')}"
            f" -> {values.get('dst_ip', '?')}:{values.get('dst_port', '?')}"
        )
    return ""


def detail_text(row: dict[str, Any]) -> str:
    parts = []
    if "ground_truth_gap" in row:
        parts.append(row["ground_truth_gap"])
    if "reason" in row:
        parts.append(row["reason"])
    if "correlation" in row:
        corr = row["correlation"]
        parts.append(f"state {corr['state']}")
        if corr.get("candidates"):
            parts.append("candidates " + ", ".join(map(str, corr["candidates"])))
        if corr.get("note"):
            parts.append(f"note: {corr['note']}")
    if "precision" in row:
        verdict = row["precision"]
        parts.append(verdict["verdict"])
        if "differing_fields" in verdict:
            parts.append("fields " + ", ".join(verdict["differing_fields"]))
        if "delta_ms" in verdict:
            parts.append(f"{verdict['delta_ms']} ms outside the window")
        if "also_fits_manifest_step" in verdict:
            parts.append(f"also fits steps/{verdict['also_fits_manifest_step']}")
    if "members" in row:
        parts.append(
            "; ".join(
                f"{m['incident_id']}: {m['correlation']['state'] if m['correlation'] else 'no row'}"
                for m in row["members"]
            )
        )
    return "; ".join(parts)
