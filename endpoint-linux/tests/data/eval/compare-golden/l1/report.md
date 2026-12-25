# NEXUS offline reconstruction evaluation

Synthetic test data. Scores demonstrate the evaluator using example inputs. Acquisition provenance is unverified.

Incident input **incidents.json** (SHA-256 `840e3489c5ccc2127e5dc1d4a28ee889dc32cde98781ed7b9b0bc92a43a81f95`).

Suppression records — not supplied.

Detection rates

- Session: detected 1/1 (100.0%), context-only counted as not detected (recommended official (pending team confirmation)); 1/1 (100.0%) with context-only runs excluded (informational). Context-only runs 0, possible context repeats 0, supplied runs 1.
- Scenario L1: detected 1/1 (100.0%), context-only counted as not detected (recommended official (pending team confirmation)); 1/1 (100.0%) with context-only runs excluded (informational). Context-only runs 0, possible context repeats 0, supplied runs 1.

Precision measures agreement among unique reported claims. Coverage measures how many independently expected relationships were verified. The passing-audit count requires a verified relationship with valid supporting evidence at the relationship level.

| Scenario | Endpoint | Evaluation | Process recall | Edge precision | Expected-edge coverage | Verified with passing edge audit | Precision lower bound | Root | Evidence audit |
|---|---|---|---:|---:|---:|---:|---:|---|---|
| L1 | linux-vm-01 | EVALUATED | 4/4 (100.0%) | 5/5 (100.0%) | 5/5 (100.0%) | 5 | N/A | CORRECT | PASS |

## L1 at linux-vm-01 · 2026-11-15T10:30:01.130Z

Manifest **0.json** (SHA-256 `683297f2be3e8bbc38a370c1ae5240666a5eae14312163fb6f1a4756300bd3b9`).
Run window 2026-11-15T10:30:01.130Z to 2026-11-15T10:30:07.100Z.
Incident **linux-vm-01:INC-20261115T103007-0001** version 1, input indices [0].

Root — Compared the reported root with the uniquely verified manifest root.
Reported edges — 5 correct, 0 incorrect, 0 unverifiable. All reported edges of the evaluated types were independently classified.

### Reconstruction details

No unresolved evaluated reconstruction details.

### Evidence integrity

5/5 relationships had valid, relevant references. The audit found 0 evidence-integrity issues. Full rule-match semantics remain unverified.

## Limitations

- Manifest observations cover scenario activity. Unrecorded activity outside those observations remains unverifiable.
- Connection fields must come from socket observations. The planned target and incident telemetry cannot fill gaps in ground truth.
- A missing incident association leaves detection status unknown.
- The report evaluates endpoint reconstruction and evidence integrity per run. Repeated lab measurements and summary statistics require genuine runs.
