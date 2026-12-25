# NEXUS offline reconstruction evaluation

Synthetic test data. Scores demonstrate the evaluator using example inputs. Acquisition provenance is unverified.

Incident input **incidents.json** (SHA-256 `11e54d238014e57ca8f9dcb5cd54a86bdd4845fc26d02f518fec26e07a018b65`).

Suppression records — not supplied.

Detection rates

- Session: detected 1/1 (100.0%), context-only counted as not detected (recommended official (pending team confirmation)); 1/1 (100.0%) with context-only runs excluded (informational). Context-only runs 0, possible context repeats 0, supplied runs 1.
- Scenario L2: detected 1/1 (100.0%), context-only counted as not detected (recommended official (pending team confirmation)); 1/1 (100.0%) with context-only runs excluded (informational). Context-only runs 0, possible context repeats 0, supplied runs 1.

Precision measures agreement among unique reported claims. Coverage measures how many independently expected relationships were verified. The passing-audit count requires a verified relationship with valid supporting evidence at the relationship level.

| Scenario | Endpoint | Evaluation | Process recall | Edge precision | Expected-edge coverage | Verified with passing edge audit | Precision lower bound | Root | Evidence audit |
|---|---|---|---:|---:|---:|---:|---:|---|---|
| L2 | linux-vm-01 | EVALUATED | 1/1 (100.0%) | 1/1 (100.0%) | 1/1 (100.0%) | 1 | N/A | UNVERIFIABLE | PASS |

## L2 at linux-vm-01 · 2026-11-15T00:00:00.000Z

Manifest **0.json** (SHA-256 `2525a19fbd96eeb947f18d5786bc740e34faabb2bb02c46cc7f645ee5cef13a1`).
Run window 2026-11-15T00:00:00.000Z to 2026-11-15T00:00:07.000Z.
Incident **linux-vm-01:INC-m8** version 1, input indices [0].
Manifest network activity — 1 planned targets, 1 socket observations. Attempt outcomes — none recorded.

Root — The independent manifest does not establish an expected incident root.
Reported edges — 1 correct, 0 incorrect, 0 unverifiable. All reported edges of the evaluated types were independently classified.

### Reconstruction details

No unresolved evaluated reconstruction details.

### Evidence integrity

1/1 relationships had valid, relevant references. The audit found 0 evidence-integrity issues. Full rule-match semantics remain unverified.
Published witnesses for NX-LIN-003 v1.0 at rule match 0 — VERIFIED. Published witnesses meet the declared rule conditions.

## Limitations

- Manifest observations cover scenario activity. Unrecorded activity outside those observations remains unverifiable.
- Connection fields must come from socket observations. The planned target and incident telemetry cannot fill gaps in ground truth.
- A missing incident association leaves detection status unknown.
- The report evaluates endpoint reconstruction and evidence integrity per run. Repeated lab measurements and summary statistics require genuine runs.
