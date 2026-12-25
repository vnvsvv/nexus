# NEXUS offline reconstruction evaluation

Input provenance is unspecified. Treat these scores as an offline comparison. Acquisition provenance is unverified.

Incident input **incidents.json** (SHA-256 `37517e5f3dc66819f61f5a7bb8ace1921282415f10551d2defa5c3eb0985b570`).

Suppression records — not supplied.

Detection rates

- Session: detected 0/1 (0.0%), context-only counted as not detected (recommended official (pending team confirmation)); 0/1 (0.0%) with context-only runs excluded (informational). Context-only runs 0, possible context repeats 0, supplied runs 1.
- Scenario L1: detected 0/1 (0.0%), context-only counted as not detected (recommended official (pending team confirmation)); 0/1 (0.0%) with context-only runs excluded (informational). Context-only runs 0, possible context repeats 0, supplied runs 1.

Precision measures agreement among unique reported claims. Coverage measures how many independently expected relationships were verified. The passing-audit count requires a verified relationship with valid supporting evidence at the relationship level.

| Scenario | Endpoint | Evaluation | Process recall | Edge precision | Expected-edge coverage | Verified with passing edge audit | Precision lower bound | Root | Evidence audit |
|---|---|---|---:|---:|---:|---:|---:|---|---|
| L1 | linux-vm-01 | MISSING_INCIDENT | N/A (0/4) | N/A (0/0) | N/A (0/5) | N/A | N/A | MISSING_INCIDENT | N/A |

## L1 at linux-vm-01 · 2026-11-15T10:30:01.130Z

Manifest **0.json** (SHA-256 `683297f2be3e8bbc38a370c1ae5240666a5eae14312163fb6f1a4756300bd3b9`).
Run window 2026-11-15T10:30:01.130Z to 2026-11-15T10:30:07.100Z.

Diagnostics — NO_INCIDENT_WITH_RUN_ANCHOR.

Root — No incident had a reliable endpoint, process and timing anchor for this manifest.
Reported edges — 0 correct, 0 incorrect, 0 unverifiable. No reported edges of the evaluated types.

### Reconstruction details

- Process step 0 (PID 4210, /usr/bin/python3) — MISSING. No associated incident.
- Process step 1 (PID 4211, /usr/bin/bash) — MISSING. No associated incident.
- Process step 2 (PID 4212, /usr/bin/cat) — MISSING. No associated incident.
- Process step 4 (PID 4215, /usr/bin/curl) — MISSING. No associated incident.
- Expected PARENT_OF at steps [0, 1] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected PARENT_OF at steps [1, 2] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected PARENT_OF at steps [1, 4] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected ACCESSED_FILE at steps [3] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [5] — NO_CORRESPONDING_REPORTED_EDGE.

### Evidence integrity

No associated incident version to audit for this run.

## Limitations

- Manifest observations cover scenario activity. Unrecorded activity outside those observations remains unverifiable.
- Connection fields must come from socket observations. The planned target and incident telemetry cannot fill gaps in ground truth.
- A missing incident association leaves detection status unknown.
- The report evaluates endpoint reconstruction and evidence integrity per run. Repeated lab measurements and summary statistics require genuine runs.
