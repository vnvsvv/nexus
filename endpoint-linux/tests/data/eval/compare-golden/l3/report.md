# NEXUS offline reconstruction evaluation

Synthetic test data. Scores demonstrate the evaluator using example inputs. Acquisition provenance is unverified.

Incident input **incidents.json** (SHA-256 `3adc2bfd0228b6aacb5a418e5346c22870b9f2354e00e1ca5e4371f0d3f981ff`).

Suppression records — not supplied.

Detection rates

- Session: detected 1/1 (100.0%), context-only counted as not detected (recommended official (pending team confirmation)); 1/1 (100.0%) with context-only runs excluded (informational). Context-only runs 0, possible context repeats 0, supplied runs 1.
- Scenario L3: detected 1/1 (100.0%), context-only counted as not detected (recommended official (pending team confirmation)); 1/1 (100.0%) with context-only runs excluded (informational). Context-only runs 0, possible context repeats 0, supplied runs 1.

Precision measures agreement among unique reported claims. Coverage measures how many independently expected relationships were verified. The passing-audit count requires a verified relationship with valid supporting evidence at the relationship level.

| Scenario | Endpoint | Evaluation | Process recall | Edge precision | Expected-edge coverage | Verified with passing edge audit | Precision lower bound | Root | Evidence audit |
|---|---|---|---:|---:|---:|---:|---:|---|---|
| L3 | linux-vm-01 | EVALUATED | 1/1 (100.0%) | 15/15 (100.0%) | 15/30 (50.0%) | 15 | N/A | UNVERIFIABLE | PASS |

## L3 at linux-vm-01 · 2026-11-15T00:00:00.000Z

Manifest **0.json** (SHA-256 `c3da224553de08578889e79a957466fd6246f90dd449e4a67e7f45b2be02749b`).
Run window 2026-11-15T00:00:00.000Z to 2026-11-15T00:00:07.000Z.
Incident **linux-vm-01:INC-m8** version 1, input indices [0].
Manifest network activity — 30 planned targets, 30 socket observations. Attempt outcomes — none recorded.

Root — The independent manifest does not establish an expected incident root.
Reported edges — 15 correct, 0 incorrect, 0 unverifiable. All reported edges of the evaluated types were independently classified.

### Reconstruction details

- Expected CONNECTED_TO at steps [16] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [17] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [18] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [19] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [20] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [21] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [22] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [23] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [24] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [25] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [26] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [27] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [28] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [29] — NO_CORRESPONDING_REPORTED_EDGE.
- Expected CONNECTED_TO at steps [30] — NO_CORRESPONDING_REPORTED_EDGE.

### Evidence integrity

15/15 relationships had valid, relevant references. The audit found 0 evidence-integrity issues. Full rule-match semantics remain unverified.
Published witnesses for NX-LIN-002 v1.0 at rule match 0 — VERIFIED. Published witnesses meet the declared rule conditions.

## Limitations

- Manifest observations cover scenario activity. Unrecorded activity outside those observations remains unverifiable.
- Connection fields must come from socket observations. The planned target and incident telemetry cannot fill gaps in ground truth.
- A missing incident association leaves detection status unknown.
- The report evaluates endpoint reconstruction and evidence integrity per run. Repeated lab measurements and summary statistics require genuine runs.
