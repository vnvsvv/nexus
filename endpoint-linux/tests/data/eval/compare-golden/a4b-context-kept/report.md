# NEXUS offline reconstruction evaluation

Caller-declared offline replay of a recorded lab capture. Not a live agent run. Acquisition provenance is unverified.

Incident input **incidents.json** (SHA-256 `9a7a98ceb2e5e35a646ce49deac2292e9adae2384d515b1677a6ac143332877f`).

Suppression records **records.jsonl** (SHA-256 `3ff1b5e2745b67d6ce8e14bb74fb2ab194688b11b310f68e6b4514ba56997f49`) — 1 record lines, 1 occurrences, 0 recording failures (0 lost, 0 pending, 0 write_failed); complete.

Provisional rows: 0.

| Line | Occurrence | Rule | Disposition | Evidence (as recorded) | Credit | Reason |
|---:|---|---|---|---|---|---|
| 1 | 8114d58958b7 | NX-LIN-003 1.0 | merged | complete | yes, 1.json | CONTEXT\_ONLY\_CREDIT |

Detection rates

- Session: detected 1/2 (50.0%), context-only counted as not detected (recommended official (pending team confirmation)); 1/1 (100.0%) with context-only runs excluded (informational). Context-only runs 1, possible context repeats 0, supplied runs 2.
- Scenario L2: detected 1/2 (50.0%), context-only counted as not detected (recommended official (pending team confirmation)); 1/1 (100.0%) with context-only runs excluded (informational). Context-only runs 1, possible context repeats 0, supplied runs 2.

Precision measures agreement among unique reported claims. Coverage measures how many independently expected relationships were verified. The passing-audit count requires a verified relationship with valid supporting evidence at the relationship level.

| Scenario | Endpoint | Evaluation | Process recall | Edge precision | Expected-edge coverage | Verified with passing edge audit | Precision lower bound | Root | Evidence audit |
|---|---|---|---:|---:|---:|---:|---:|---|---|
| L2 | linux-vm-01 | EVALUATED | 1/1 (100.0%) | N/A (1/19) | 1/1 (100.0%) | 1 | 5.3% | UNVERIFIABLE | PASS |
| L2 | linux-vm-01 | CONTEXT_ONLY | N/A (0/1) | N/A (0/0) | N/A (0/1) | N/A | N/A | UNVERIFIABLE | N/A |

## L2 at linux-vm-01 · 2026-11-15T10:00:00.500Z

Manifest **0.json** (SHA-256 `3ee82cbf67b6c16b3279ec9e750106350a44d8eb7f6650a0edd89d9507120cc5`).
Run window 2026-11-15T10:00:00.500Z to 2026-11-15T10:00:08.000Z.
Incident **linux-vm-01:INC-20261115T100001-p001** version 2, input indices [1].
Manifest network activity — 1 planned targets, 1 socket observations. Attempt outcomes — none recorded.

Diagnostics — SUPERSEDED_INCIDENT_VERSIONS, SHARED_INCIDENT.

Root — The independent manifest does not establish an expected incident root.
Reported edges — 1 correct, 0 incorrect, 18 unverifiable. Some edges lack sufficient independent comparison data.
1 edges excluded, proven correct for another supplied run.
Shared incident — runs 0.json, 1.json.
Edges of linux-vm-01:INC-20261115T100001-p001, each counted once across its runs: 2 correct, 0 incorrect, 18 unverifiable of 20 (N/A (2/20), lower bound 10.0%).

### Reconstruction details

- Edge 4 (CONNECTED_TO, linux-vm-01:p2 → net:192.168.20.10:9002/TCP) — UNVERIFIABLE for this run and VERIFIED_CORRECT for 1.json (SHA-256 `d21de27d7797615e8960683f4c3b4f8bdf214104fc0193e1f4f6ee31af5e0e24`); excluded from this run's precision.
- Edge 0 (PARENT_OF, linux-vm-01:sh → linux-vm-01:p1) — UNVERIFIABLE. Manifest parent PID or reported parent process identity is unavailable.
- Edge 1 (PARENT_OF, linux-vm-01:sh → linux-vm-01:scan0) — UNVERIFIABLE. Child process was not independently identified.
- Edge 2 (PARENT_OF, linux-vm-01:sh → linux-vm-01:p2) — UNVERIFIABLE. Child process was not independently identified.
- Edge 5 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9100/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 6 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9101/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 7 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9102/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 8 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9103/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 9 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9104/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 10 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9105/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 11 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9106/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 12 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9107/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 13 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9108/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 14 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9109/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 15 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9110/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 16 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9111/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 17 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9112/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 18 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9113/TCP) — UNVERIFIABLE. Source process was not independently identified.
- Edge 19 (CONNECTED_TO, linux-vm-01:scan0 → net:192.168.20.10:9114/TCP) — UNVERIFIABLE. Source process was not independently identified.

### Evidence integrity

20/20 relationships had valid, relevant references. The audit found 0 evidence-integrity issues. Full rule-match semantics remain unverified.
Published witnesses for NX-LIN-003 v1.0 at rule match 0 — VERIFIED. Published witnesses meet the declared rule conditions.
Published witnesses for NX-LIN-002 v1.0 at rule match 1 — VERIFIED. Published witnesses meet the declared rule conditions.

## L2 at linux-vm-01 · 2026-11-15T10:00:29.500Z

Manifest **1.json** (SHA-256 `d21de27d7797615e8960683f4c3b4f8bdf214104fc0193e1f4f6ee31af5e0e24`).
Run window 2026-11-15T10:00:29.500Z to 2026-11-15T10:00:37.000Z.
Manifest network activity — 1 planned targets, 1 socket observations. Attempt outcomes — none recorded.

Diagnostics — RUN_REPRESENTED_AS_CONTEXT.

Represented only as context in **linux-vm-01:INC-20261115T100001-p001** version 2, tied by 1 suppression record(s); no detection credit.
Context reconstruction (informational, never counted): recall 1/1 (100.0%), precision N/A (1/19), 1 edges excluded as proven for another run, coverage 1/1 (100.0%).

Suppression records

- records.jsonl line 1, occurrence 8114d58958b7db414366ccb3cd190b7da4c9564a74057ca6671da1f1bbaeebef, NX-LIN-003 at 2026-11-15T10:00:30.200Z, incident version 1.

Root — The incident's root belongs to the detection that opened it.
Reported edges — 0 correct, 0 incorrect, 0 unverifiable. No reported edges of the evaluated types.

### Reconstruction details

Reconstruction details are unavailable.

### Evidence integrity

No associated incident version to audit for this run.

## Other incident versions audited

### linux-vm-01:INC-20261115T100001-p001 version 1 · SUPERSEDED

4/4 relationships had valid, relevant references. The audit found 0 evidence-integrity issues. Full rule-match semantics remain unverified.
Published witnesses for NX-LIN-003 v1.0 at rule match 0 — VERIFIED. Published witnesses meet the declared rule conditions.


## Limitations

- Manifest observations cover scenario activity. Unrecorded activity outside those observations remains unverifiable.
- Connection fields must come from socket observations. The planned target and incident telemetry cannot fill gaps in ground truth.
- A missing incident association leaves detection status unknown.
- The report evaluates endpoint reconstruction and evidence integrity per run. Repeated lab measurements and summary statistics require genuine runs.
