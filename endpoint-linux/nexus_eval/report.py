"""Render deterministic reports and stage both files before replacing either."""

import json
import re
from collections.abc import Callable
from contextlib import ExitStack
from html import escape
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

PROVENANCE = {
    "synthetic": "Synthetic test data. Scores demonstrate the evaluator using example inputs.",
    "measured": "Caller-declared measured inputs. Provenance depends on the supplied recordings.",
    "replayed": "Caller-declared offline replay of a recorded lab capture. Not a live agent run.",
    "unspecified": "Input provenance is unspecified. Treat these scores as an offline comparison.",
}


def untrusted(value: object, limit: int = 200) -> str:
    """Text taken from an input file, made safe to show: every backslash and every
    character that is not printable (newline, escape sequences, NUL, line and bidi
    controls) becomes a visible escape, and the result is at most `limit` characters long
    plus a note of the original length. Never trusted, never parsed."""
    text = str(value)
    shown: list[str] = []
    size = 0
    for char in text:
        piece = (
            char
            if char.isprintable() and char != "\\"
            else char.encode("unicode_escape").decode("ascii")
        )
        if size + len(piece) > limit:
            shown.append(f"... [{len(text)} chars]")
            break
        shown.append(piece)
        size += len(piece)
    return "".join(shown)


def inline(value: object) -> str:
    escaped = escape(str(value).replace("\r", " ").replace("\n", " "), quote=False)
    return re.sub(r"([\\`*_\[\]|])", lambda match: "\\" + match[0], escaped)


def percent(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.1%}"


def metric(data: dict[str, Any]) -> str:
    score = percent(data["value"])
    counts = f"{data['numerator']}/{data['denominator']}"
    return f"{counts} ({score})" if data["value"] is not None else f"{score} ({counts})"


def render_summary(report: dict[str, Any]) -> str:
    inputs = report["incident_input"]
    lines = [
        "# NEXUS offline reconstruction evaluation",
        "",
        PROVENANCE[report["provenance"]["caller_declared"]]
        + " Acquisition provenance is unverified.",
        "",
        f"Incident input **{inline(inputs['name'])}** (SHA-256 `{inputs['sha256']}`).",
        "",
        *record_input_lines(report),
        *record_breakdown_lines(report),
        *rate_lines(report["detection_rates"]),
        "",
        "Precision measures agreement among unique reported claims. Coverage measures how many independently expected relationships were verified. The passing-audit count requires a verified relationship with valid supporting evidence at the relationship level.",
        "",
        "| Scenario | Endpoint | Evaluation | Process recall | Edge precision | Expected-edge coverage | Verified with passing edge audit | Precision lower bound | Root | Evidence audit |",
        "|---|---|---|---:|---:|---:|---:|---:|---|---|",
    ]
    for run in report["runs"]:
        precision = run["edge_precision"]
        evidence = run.get("evidence_integrity", {}).get("status", "N/A")
        if "member_incidents" in run:
            evidence = "/".join(
                member["evidence_integrity"]["status"] for member in run["member_incidents"]
            )
        cells = [
            inline(run["scenario"]),
            inline(run["endpoint_id"]),
            run["status"],
            metric(run["process_recall"]),
            metric(precision) + (" (provisional)" if precision.get("provisional") else ""),
            metric(run["expected_edge_coverage"]),
            (
                str(run["verified_correct_with_passing_edge_audit"])
                if "incident" in run
                else "N/A"
            ),
            percent(precision["lower_bound"]),
            run["root"]["classification"],
            evidence,
        ]
        lines.append("| " + " | ".join(cells) + " |")

    for run in report["runs"]:
        manifest = run["manifest"]
        lines += [
            "",
            f"## {inline(run['scenario'])} at {inline(run['endpoint_id'])} · {run['start_utc']}",
            "",
            f"Manifest **{inline(manifest['name'])}** (SHA-256 `{manifest['sha256']}`).",
            f"Run window {run['start_utc']} to {run['end_utc']}.",
        ]
        if "member_incidents" in run:
            lines.append(
                "Linked incidents, predecessor first — "
                + "; ".join(
                    f"**{inline(member['incident_id'])}** version {member['version']}"
                    for member in run["member_incidents"]
                )
                + ". Figures above combine them, counting each observation and claim once."
            )
            for metrics in run["member_metrics"]:
                lines.append(
                    f"- Alone, {inline(metrics['incident_id'])}: recall {metric(metrics['process_recall'])}, "
                    f"precision {metric(metrics['edge_precision'])}, coverage {metric(metrics['expected_edge_coverage'])}, "
                    f"root {metrics['root']['classification']}."
                )
            for member in run["member_roots"]:
                code = f" ({member['reason_code']})" if "reason_code" in member else ""
                lines.append(
                    f"- Root in {inline(member['incident_id'])}: {member['classification']}{code}."
                )
            for between in run.get("linked_non_anchoring_incidents", []):
                lines.append(
                    f"- {inline(between['incident_id'])} lies between members but does not anchor this run; it earns nothing."
                )
        elif "incident" in run:
            incident = run["incident"]
            lines.append(
                f"Incident **{inline(incident['incident_id'])}** version {incident['version']}, input indices {incident['input_indices']}."
            )
        if "manifest_network" in run:
            network = run["manifest_network"]
            outcomes = (
                ", ".join(
                    f"{count} {outcome}"
                    for outcome, count in network["attempt_outcomes"].items()
                )
                or "none recorded"
            )
            lines.append(
                f"Manifest network activity — {network['planned_targets']} planned targets, "
                f"{network['socket_observations']} socket observations. Attempt outcomes — {outcomes}."
            )
        if run["diagnostics"]:
            lines += ["", f"Diagnostics — {', '.join(run['diagnostics'])}."]
        if run["status"] == "CONTEXT_ONLY":
            context = run["context_incident"]
            lines += [
                "",
                f"Represented only as context in **{inline(context['incident_id'])}** version {context['version']}, "
                f"tied by {run['context_records']} suppression record(s); no detection credit.",
            ]
            if run.get("provisional"):
                lines.append("Provisional: uniqueness is not certified.")
            for found in run.get("unverifiable_records_in_scope", []):
                lines.append(
                    f"- Unverifiable record of this endpoint and rule, line {found['line']}: "
                    f"{inline(found['reason_code'])}, {inline(found['uniqueness_effect'])}."
                )
            if "context_reconstruction" in run:
                block = run["context_reconstruction"]
                excluded = block["edge_precision"].get("excluded_edges")
                note = f", {excluded} edges excluded as proven for another run" if excluded else ""
                lines.append(
                    f"Context reconstruction (informational, never counted): recall {metric(block['process_recall'])}, "
                    f"precision {metric(block['edge_precision'])}{note}, coverage {metric(block['expected_edge_coverage'])}."
                )
        if "possible_context_repeat_reason" in run:
            lines += [
                "",
                f"Possible context repeat — {run['possible_context_repeat_reason']}. Not detected; no credit.",
            ]
        if "suppression_records" in run:
            lines += ["", "Suppression records", ""]
            for record in run["suppression_records"]:
                version = (
                    f", incident version {record['incident_version']}"
                    if "incident_version" in record
                    else ""
                )
                lines.append(
                    f"- {inline(record['file'])} line {record['line']}, occurrence {inline(record['occurrence_id'])}, "
                    f"{inline(record['rule_id'])} at {record['matched_at_utc']}{version}."
                )
        if "own_repeat_records" in run:
            lines.append(
                f"{run['own_repeat_records']} suppression record(s) repeat this run's own detection; informational."
            )
        if run["status"] == "AMBIGUOUS_INCIDENT" and run["incident_candidates"]:
            lines += ["", "Candidate incidents", ""]
            for candidate in run["incident_candidates"]:
                options = ", ".join(
                    inline(name) for name in candidate["candidate_manifests"]
                )
                lines.append(
                    f"- {inline(candidate['incident_id'])} version {candidate['version']} → {options}"
                )
        precision = run["edge_precision"]
        lines += [
            "",
            f"Root — {run['root']['reason']}",
            f"Reported edges — {precision['numerator']} correct, {precision['incorrect']} incorrect, {precision['unverifiable']} unverifiable. {precision['reason']}",
        ]
        if precision.get("excluded_edges"):
            lines.append(
                f"{precision['excluded_edges']} edges excluded, proven correct for another supplied run."
            )
        if "sharing_runs" in run:
            lines.append(
                "Shared incident — runs "
                + ", ".join(inline(name) for name in run["sharing_runs"])
                + "."
            )
            shared_figures = (
                [(run["incident"], run["shared_incident_precision"])]
                if "shared_incident_precision" in run
                else [
                    (member, member["shared_incident_precision"])
                    for member in run.get("member_incidents", [])
                    if "shared_incident_precision" in member
                ]
            )
            for incident, shared in shared_figures:
                lines.append(
                    f"Edges of {inline(incident['incident_id'])}, each counted once across its runs: "
                    f"{shared['numerator']} correct, {shared['incorrect']} incorrect, "
                    f"{shared['unverifiable']} unverifiable of {shared['denominator']}"
                    f" ({metric(shared)}, lower bound {percent(shared['lower_bound'])})."
                )
        if "anchor_added_in_version" in run:
            lines.append(
                f"This run's anchor was added in incident version {run['anchor_added_in_version']}; earlier anchors are unchanged."
            )
        lines += ["", "### Reconstruction details", ""]
        details = [
            f"- Duplicate relationship {index} was excluded from precision."
            for index in run["duplicate_relationship_indices"]
        ]
        for edge in run.get("edges_attributed_to_other_runs", []):
            names = ", ".join(
                f"{inline(item['manifest']['name'])} (SHA-256 `{item['manifest']['sha256']}`)"
                for item in edge["justified_by"]
            )
            details.append(
                f"- Edge {edge['relationship_index']} ({edge['type']}, {inline(edge['from'])} → {inline(edge['to'])}) — "
                f"UNVERIFIABLE for this run and VERIFIED_CORRECT for {names}; excluded from this run's precision."
            )
        for conflict in run.get("cross_incident_conflicts", []):
            where = ", ".join(inline(item["incident_id"]) for item in conflict["incidents"])
            fields = f" ({', '.join(conflict['fields'])})" if "fields" in conflict else ""
            details.append(
                f"- {conflict['code']} on {conflict['kind']} {inline(conflict['key'])}{fields} between {where}."
            )
        for change in run.get("version_anchor_changes", []):
            details.append(
                f"- Incident {inline(change['incident_id'])} version {change['earlier_version']} → {change['later_version']} — "
                f"{change['reason']} for {inline(change['rule_id'])} rule match {change['earlier_rule_match_index']} "
                f"(runs {', '.join(map(inline, change['runs']))})."
            )
        for gap in run.get("manifest_observation_gaps", []):
            fields = ", ".join(gap["missing_fields"])
            details.append(
                f"- Manifest step {gap['manifest_step']} lacks observed {fields}."
            )
        for process in run["processes"]:
            if process["classification"] != "VERIFIED":
                candidates = ", ".join(
                    map(inline, process.get("candidate_process_instance_ids", []))
                )
                suffix = f" Candidates are {candidates}." if candidates else ""
                details.append(
                    f"- Process step {process['manifest_step']} (PID {process['pid']}, {inline(process['binary'])}) — "
                    f"{process['classification']}. {process['reason']}{suffix}"
                )
            elif process.get("parent_pid_conflict"):
                details.append(
                    f"- Process step {process['manifest_step']} — Reported parent PID disagrees with the manifest."
                )
        for edge in run["relationships"]:
            if edge["classification"] != "VERIFIED_CORRECT":
                details.append(
                    f"- Edge {edge['relationship_index']} ({edge['type']}, {inline(edge['from'])} → "
                    f"{inline(edge['to'])}) — {edge['classification']}. {edge['reason']}"
                )
        for expected in run["unverified_expected_relationships"]:
            details.append(
                f"- Expected {expected['type']} at steps {expected['manifest_steps']} — {expected['classification']}."
            )
        lines.extend(
            details
            or [
                (
                    "No unresolved evaluated reconstruction details."
                    if run["status"] == "EVALUATED"
                    else "Reconstruction details are unavailable."
                )
            ]
        )
        lines += ["", "### Evidence integrity", ""]
        if "member_incidents" in run:
            for member in run["member_incidents"]:
                lines += [
                    f"{inline(member['incident_id'])} version {member['version']}:",
                    *audit_lines(member["evidence_integrity"]),
                    "",
                ]
        elif "evidence_integrity" not in run:
            lines.append("No associated incident version to audit for this run.")
        else:
            lines.extend(audit_lines(run["evidence_integrity"]))

    if "incident_links" in report:
        lines += ["", "## Incident links", ""]
        for link in report["incident_links"]["links"]:
            state = "usable" if link["usable"] else "unusable"
            note = f", {link['diagnostic']}" if "diagnostic" in link else ""
            lines.append(
                f"- {inline(link['incident_id'])} → "
                + (", ".join(map(inline, link["related_incident_ids"])) or "none")
                + f" ({state}{note})."
            )
    if report["other_incident_audits"]:
        lines += ["", "## Other incident versions audited", ""]
        for incident in report["other_incident_audits"]:
            lines += [
                f"### {inline(incident['incident_id'])} version {incident['version']} · {incident['status']}",
                "",
                *audit_lines(incident["evidence_integrity"]),
                "",
            ]
    lines += [
        "",
        "## Limitations",
        "",
        *(f"- {item}" for item in report["limitations"]),
    ]
    return "\n".join(lines) + "\n"


def recorded_value(row: dict[str, Any], name: str) -> str:
    if row[name] is None:
        return "not recorded"
    unknown = " (unknown value)" if name in row.get("unknown_values", []) else ""
    return inline(untrusted(row[name])) + unknown


def record_breakdown_lines(report: dict[str, Any]) -> list[str]:
    rows = report.get("suppression_record_breakdown")
    if not rows:
        return []
    lines = [
        "| Line | Occurrence | Rule | Disposition | Evidence (as recorded) | Credit | Reason |",
        "|---:|---|---|---|---|---|---|",
    ]
    for row in rows:
        unknown = row.get("unknown_values", [])
        rule = f"{inline(untrusted(row['rule_id']))} {inline(untrusted(row['rule_version']))}"
        if "rule_id/rule_version" in unknown:
            rule += " (unknown value)"
        credit = "no"
        if row["credit"]:
            credit = f"yes, {inline(row['run'])}"
            if not row["uniqueness_certified"]:
                credit += " (provisional: uniqueness not certified)"
        reason = row["reason_code"]
        if row.get("evidence_disagrees"):
            reason += ", RECORD_EVIDENCE_DISAGREES"
        reason = inline(reason)
        if "uniqueness_effect" in row:
            reason += f", {inline(row['uniqueness_effect'])}"
        if "reason_detail" in row:
            reason += f". {inline(row['reason_detail'])}"
        if "core_reason" in row:  # Core's own free text: shown, never trusted or acted on
            reason += f". Core's reason (untrusted text): {inline(row['core_reason'])}"
        lines.append(
            f"| {row['line']} | {inline(row['occurrence_id'][:12])} | {rule} | "
            f"{recorded_value(row, 'disposition')} | {recorded_value(row, 'evidence')} | "
            f"{credit} | {reason} |"
        )
    return [*lines, ""]


def record_input_lines(report: dict[str, Any]) -> list[str]:
    records = report.get("suppression_record_input")
    if records is None:
        return ["Suppression records — not supplied.", ""]
    failures = (
        f", {records['recording_failures']} recording failures"
        if "recording_failures" in records
        else ", no summary line"
    )
    if "lost" in records:
        failures += (
            f" ({records['lost']} lost, {records['pending']} pending, "
            f"{records['write_failed']} write_failed)"
        )
    if "records_with_unknown_values" in records:
        failures += (
            f", {records['records_with_unknown_values']} record(s) with unknown values "
            "(no credit)"
        )
    if "diagnostic_field_oddities" in records:
        found = dict(records["diagnostic_field_oddities"])
        failures += (
            f", {found.pop('records')} record(s) with diagnostic field oddities "
            f"({', '.join(f'{name} {count}' for name, count in found.items())}; "
            "informational, no effect on credit or provisional labels)"
        )
    state = "complete" if records["records_file_complete"] else "INCOMPLETE"
    if "unverifiable_records" in records:
        state += (
            f"; {records['unverifiable_records']} unverifiable record(s) affect uniqueness "
            "for their endpoint and rule"
        )
    return [
        f"Suppression records **{inline(records['name'])}** (SHA-256 `{records['sha256']}`) — "
        f"{records['record_lines']} record lines, {records['occurrences']} occurrences{failures}; {state}.",
        "",
        f"Provisional rows: {report['provisional_rows']}.",
        "",
    ]


def rate_lines(rates: dict[str, Any]) -> list[str]:
    """Both M13 rates, always together, with the counts (design §6)."""
    lines = []
    for label, block in [("Session", rates["session"])] + [
        (f"Scenario {inline(name)}", block) for name, block in rates["per_scenario"].items()
    ]:
        strict = block["detection_rate_context_only_counted_as_not_detected"]
        excluded = block["detection_rate_context_only_excluded"]
        provisional = block.get("provisional_context_only_runs")
        note = f" ({provisional} provisional, not excluded)" if provisional else ""
        label_note = ", provisional" if excluded.get("provisional") else ""
        lines.append(
            f"- {label}: detected {metric(strict)}, context-only counted as not detected "
            f"({strict['label']}); {metric(excluded)} with context-only runs excluded ({excluded['label']}{label_note}). "
            f"Context-only runs {block['context_only_runs']}{note}, possible context repeats "
            f"{block['possible_context_repeat_runs']}, supplied runs {block['supplied_runs']}."
        )
    return ["Detection rates", "", *lines]


def audit_lines(audit: dict[str, Any]) -> list[str]:
    count = audit["relationships_audited"]
    findings = audit["findings"]
    valid = audit["relationships_with_valid_references"]
    lines = [
        f"{valid}/{count} relationships had valid, relevant references. The audit found {len(findings)} evidence-integrity issues. Full rule-match semantics remain unverified."
    ]
    for match in audit.get("published_rule_witnesses", []):
        lines.append(
            f"Published witnesses for {inline(match['rule_id'])} v{inline(match['rule_version'])} "
            f"at rule match {match['rule_match_index']} — {match['status']}. {match['detail']}"
        )
    if findings:
        lines.append("")
        for finding in findings:
            ref = (
                f" Reference {inline(finding['reference'])}."
                if "reference" in finding
                else ""
            )
            lines.append(
                f"- {finding['code']} at {inline(finding['location'])}. {finding['detail']}{ref}"
            )
    return lines


def write_reports(
    report: dict[str, Any],
    markdown: Path,
    data: Path,
    render: Callable[[dict[str, Any]], str] = render_summary,
) -> None:
    outputs = [
        (markdown, render(report)),
        (
            data,
            json.dumps(
                report, ensure_ascii=True, allow_nan=False, indent=2, sort_keys=True
            )
            + "\n",
        ),
    ]
    with ExitStack() as cleanup:
        staged = []
        for target, body in outputs:
            with NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                newline="\n",
                dir=target.parent,
                delete=False,
            ) as stream:
                temporary = Path(stream.name)
                cleanup.callback(temporary.unlink, missing_ok=True)
                stream.write(body)
            staged.append((temporary, target))
        for temporary, target in staged:
            temporary.replace(target)
