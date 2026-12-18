# Run evidence template (lab runs: L1, W1, G-gates)

Copy this file for each run and fill it. Rules:

- Write what was observed. Write "not observed" or "unavailable" for anything missing. Never guess a value.
- Keep raw files, screenshots and the filled evidence **out of the repo** (they can hold tokens, DB URLs and private paths).
- Never write a token, password or DB URL in this file or in a screenshot. Redact before sharing.

## 0. Plain statements (keep, edit only what is false)

- Run: `<L1 | W1 | other>`, number `<1, 2, ...>`, date (UTC) `<YYYY-MM-DD>`.
- Who ran the commands: `<name(s)>`. Who reviewed: `<name(s)>`.
- Incident submission: `<manual with post_manual_incident.py | agent>`.
- Command lines in the stored incident: `<yes | no>` (the manual Linux sender strips them; an agent may send them).
- Host events: `<live capture | REPLAY of a copy of the real sensor log, taken after the run | synthetic>`. If replay or synthetic, say why and how the copy was made.
- Receiver: `<receiver-vm | windows-vm-01 | other>` at `<ip:port>`. If it is not the VM the scenario targets, say so.
- Traffic stayed inside the approved isolated lab network: `<yes/no>`.
- Session recording: `<yes: file + SHA-256 | no>`. Receiver-side console or log: `<yes | no>`.

## 1. Setup

| Item | Value |
|---|---|
| Endpoint VM, OS, kernel / build | |
| Sensor and version, policies or profile active (names, hashes) | |
| Interpreter used for the scenario (`readlink -f`) | |
| Code version (commit SHA of the repo copy, and how it got to the VM) | |
| Package archive SHA-256 (if an offline package was used) | |
| Gateway code version, services started (registry, correlator, API, flows) | |
| TLS certificate SHA-256 fingerprint | |
| `MATCH_TOLERANCE_SECONDS` used | |
| Receiver: file, command, bind address | |

## 2. Clock

| Item | Value |
|---|---|
| Method (chrony from gateway / HTTP Date header / other) | |
| Offset measured before the run, and with which command | |
| Resolution or accuracy limit of the method | |
| Was a step applied after the sensor started? | |
| Offset applied by the correlator (`clock_offset_applied_ms`) | |

## 3. Pre-flight (before the scenario)

- Plain connection test (command, result, local port): `<...>`
- Sensor event for that connection: source port `<number>` (**0 means stop**), binary, parent: `<...>`
- Gateway registry row for it: `<id, tuple, interface, endpoint, state>`

## 4. Scenario run

- Command: `<exact command>`
- Exit code: `<...>`, receiver answered: `<code>`, manifest: `<path>`, SHA-256 `<hash>`

## 5. Events and incident

- Events file: `<path>`, SHA-256 `<hash>`, number of events `<n>`. Raw sensor log copy: `<path>`, SHA-256 `<hash>`.
- Local validation (`--validate-only`): `<output>`
- Submit receipt: `<status, incident id, version, received_at_utc>`
- Stored incident (exported JSON, SHA-256 `<hash>`): rule id `<>`, severity `<>`, process chain `<>`, binaries `<>`, endpoint id `<>`, incident id `<>`, no command lines in the payload `<yes/no>`

## 6. Connection tuple across sources

| Field | Sensor event | Manifest | Gateway record (conntrack / registry) |
|---|---|---|---|
| Source IP | | | |
| Source port | | | |
| Destination IP | | | |
| Destination port | | | |
| Protocol | | | |
| Time (UTC) | | | |
| Interface / state | | | |

Agree across all three: `<yes/no>`. Differences: `<...>`

## 7. Correlator decision

- State `<matched/unmatched/...>`, score `<>`, gateway connection id `<>`, candidates `<>`
- Time gap `dt` between host and gateway first_seen: `<seconds>`. Score check: `1.0 + 0.5 + 0.5 + max(0, 0.5 - dt/T) = <>`
- That formula is the best case. In `server/correlator.py` `score()`, a wrong direction gives -0.5 instead of +0.5, and a local IP the endpoint does not own gives -1.0 instead of +0.5.
- "Lag" (if reported) means: `<state exactly which two timestamps>`
- View schema check: `<HTTP code, schema errors>`

## 8. Pass checklist

- [ ] Scenario exit 0 and the receiver answered as expected
- [ ] Local validation passed
- [ ] Flow present in `gateway_connections`
- [ ] Submit acknowledged
- [ ] Correlator state and score as required (>= 1.5, matched)
- [ ] Tuple agrees across sensor, manifest and gateway
- [ ] Stored incident content checked (section 5)
- [ ] Plain statements in section 0 are true and visible

Result: `<PASS | PASS WITH LIMITS | FAIL | INCOMPLETE>`. Do not change a rule or rewrite evidence to change the result.

## 9. Deviations and reruns

Every failure, retry and unexpected step in order, with time and output: `<none | ...>`

## 10. Limits (what this run does not show)

- Acquisition: `<live | replayed | synthetic>` and what that does not prove.
- Submission: `<manual | agent>`.
- Scope: `<one run, IPv4 only, one connection, ...>`.
- Missing evidence: `<...>`

## 11. Secrets and exposure

- Token or credential used: `<name only, never the value>`. Where it appeared (screen, chat, AI assistant chat, file): `<list>`. Rotation: `<done on date | pending, due before ...>`.
- Files and screenshots scanned for tokens and DB URLs before sharing: `<yes, how>`.

## 12. Files (kept outside the repo)

| File | Where it is saved | SHA-256 |
|---|---|---|
| Screenshots (original files, not copies) | | |
| Raw sensor log copy | | |
| Events file | | |
| Manifest | | |
| Incident, correlation and gateway connection exports | | |
| Receiver script | | |
| Session recording | | |
