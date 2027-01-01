# NEXUS offline reconstruction evaluation

Compare canonical endpoint incidents with independently recorded Linux scenario
manifests. The comparison and the evidence audit both run on local files.

## Run

Set up a Python 3.11 environment from the repository root.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[tools]'
python -m pip install -e './endpoint-core[dev]'
```

Endpoint Core supplies the canonical rule metadata loader for comparison and testing. The comparison itself uses the
shared contracts installed from the root. Module invocation leaves the shared
packaging independent of M7.

```bash
PYTHONPATH=endpoint-linux python -m nexus_eval compare \
  --incidents incidents.json \
  --manifests ./manifests \
  --out report.md \
  --json-out report.json \
  --provenance measured
```

Add `--suppression-records records.jsonl` only for a lab evaluation run whose Core
recorder was enabled (see "Context-only runs (M7)").

Use `--provenance synthetic` for test data. The default is `unspecified`.
`measured` is a caller declaration for incidents that a running agent produced.
`replayed` is a caller-declared offline replay of a recorded lab capture. Not a
live agent run.
Keep the reports with their original inputs when archiving a comparison.

### Input and output formats

- `--incidents` takes one canonical `Incident` object or a JSON list of them.
  An empty list represents a run without supplied incidents. Each item must
  pass the shared JSON Schema and `nexus_contracts.Incident` model, including the
  embedded event and connection formats. M7 also checks that timestamps parse
  as timezone-aware calendar date-times.
- `--manifests` takes one file or a directory of immediate `*.json` manifest
  files sorted by filename. Keep reports and unrelated JSON outside that directory.
  Required fields are `scenario`, `endpoint_id`, `start_utc`, `end_utc`, and
  `steps`. Times in this input are UTC with milliseconds and `Z`. Steps describe
  processes, file observations or socket observations. An activity must belong to a unique process observation
  by PID and available bounds. Reused PIDs can appear in disjoint process
  windows. Overlapping executions of one PID, duplicate observations,
  contradictory root declarations and impossible time bounds are input errors.
- The [L1 writer](../../lab/scenarios/l1_stage_and_send.py) supplies the legacy
  fields `root_pid`, `root_binary`, and `target`. L2/L3 accept those fields and
  may omit the root pair when the expected incident root is unknown. The
  workload's process step still records its PID and the independently observed
  executable when available. The process observation timestamp establishes that
  it was running at that time. Independently known start, end and wait facts
  can narrow the bounds. The run window alone does not establish the process's
  exact exit time.
- L2/L3 keep the endpoint plan in `planned_targets` and put attempted connects
  in `attempts` with PID, target, bounds and outcome (`established`, `refused`,
  `timeout`, `error`, or `unknown`). An established attempt can point to the
  zero-based `connection_step` for its observed socket. That step must be unique
  to the attempt and agree on PID and bounds. Unknown socket fields are omitted.
  Positive scoring uses socket observations in `steps`. Plans and attempts alone
  do not create expected edges. Missing socket data can leave a recognized
  observation uncovered. L2/L3 require explicit socket observation bounds for a
  verified match.
- The JSON report identifies inputs by filename and SHA-256. Every run result
  names its incident version and zero-based input index when a unique incident
  is selected. `manifest_step` and `manifest_steps` refer to zero-based indices
  in the manifest's `steps` array. Relationship indices refer to the incident's
  `relationships` array, except in a linked run (below), where `relationships`
  holds combined claims: `relationship_index` is the claim's position and
  `member_rows` gives each member incident's own relationship index and verdict. Evidence findings identify the affected location and,
  when available, the event ID. A metric value of `null` corresponds to N/A.
- The Markdown report summarizes each run and includes unresolved observations,
  evidence findings, and input provenance. Evidence defects remain reviewable
  for unmatched, ambiguous and superseded incident versions. Reports omit raw
  command lines, user names and embedded events. They can contain process IDs,
  executable names, file paths and network endpoints.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Both reports were written. Read their statuses to assess reconstruction and evidence, including missing or ambiguous runs. |
| `2` | Invalid CLI usage, JSON, canonical incident, manifest, conflicting incident version, invalid or conflicting suppression record, or output collision. |
| `3` | File access or report writing failed. |

Invalid inputs leave existing reports untouched. Both report bodies are staged
before either file is replaced. Each replacement is atomic for its own file.
A failure during the second replacement can leave the first report updated.
Put the report files at distinct paths. Outputs can replace previous reports.

Missing or unreadable rule metadata produces a rule-metadata I/O diagnostic.
Malformed metadata produces a configuration diagnostic. Neither case writes reports.

### Run and process association

1. For L1, establish the same Linux endpoint and at least two distinct manifest executions with exact PID and executable
   matches to separate identities bound in the same versioned rule match. Each bound
   event must satisfy the declared step checks and run-local timing.
   Two uniquely identified bound executions can associate through a parent-child
   link or a common verified parent. Three distinct, uniquely timed bindings in
   the same rule match can associate even when the parent claims disagree.
   The L1 inputs have no shared acquisition run ID. A lone context node cannot associate a run.
   Compare observation times against activity, even when the incident was
   constructed much later. A process with an explicit observation time may
   start up to one second before that time for the L1 interpreter launch.
   A much older start with an open lifetime needs a contemporaneous event to
   verify the observed identity.
2. Association is computed per rule match: a rule match *anchors* a run when it
   alone satisfies the checks above. Evaluate the run only when one incident ID
   anchors it, and score that ID's highest version. Collapse identical
   submissions of a version and reject conflicting submissions of the same ID and
   version. Multiple IDs for one run are ambiguous. Missing association leaves
   detection status unknown.
   - **Versions (M7).** A later version may *add* anchors. Every anchor of an
     earlier version must still be present in each later version with the same
     rule, bound event IDs, bound evidence content, `matched_at_utc`, rule version
     and anchored runs. Otherwise every run that the incident anchored in any
     version is `AMBIGUOUS_INCIDENT` with `VERSION_ANCHORS_CHANGED` and a
     `version_anchor_changes` entry: `ANCHOR_DISAPPEARED` (the rule match is gone),
     `ANCHOR_REPLACED` (it now anchors other runs, or none) or
     `ANCHOR_CONTRADICTED` (same bindings, different content). A latest version
     with no remaining anchor keeps `LATEST_VERSION_HAS_NO_RUN_ANCHOR`. When an
     incident's versions anchor two or more runs, a run first anchored by a later
     version carries `ANCHOR_ADDED_IN_LATER_VERSION` and `anchor_added_in_version`.
   - **Shared incidents (M7).** One incident may anchor several runs when each is
     anchored by its own rule matches. A rule match anchoring two runs
     (`RULE_MATCH_ANCHORS_MULTIPLE_RUNS`) or two runs whose anchoring rule matches
     bind a common process (`RUN_ANCHORS_SHARE_PROCESSES`) stay ambiguous.
3. Match canonical nodes by PID, exact Linux executable path or explicit
   `invoked_binary` alias, and compatible node or event timing. Use the
   process-start event's PPID to distinguish candidates when available. Missing
   PPID can leave a competitor unresolved. For an otherwise verified process,
   a PPID disagreement is reported separately from identity and root correctness.
   A unique, usable in-incident parent node
   also supplies a reported parent PID through the node's parent-instance ID.
   An absent or nonunique parent reference supplies no PID. A resolved parent
   instance must be alive at the child's known start. A known boundary is
   inclusive. Missing lifetime bounds leave that part of ancestry unresolved.
   A direct manifest observation that the sole candidate parent was already
   running can disprove its reported late start without disproving the child's
   identity. The audit still flags the link. Excluding an expired or
   out-of-window parent from manifest matching does not resolve an explicit
   ancestry contradiction.
   Foreign endpoint namespaces receive no local identity credit. Placeholder nodes, unanchored candidates, and
   identities that could satisfy multiple observations receive no recall credit.

For L2/L3, require the scenario's canonical rule ID and version and a usable
published witness set. The matching workload is a unique process execution
verified by PID, exact observed executable, and time. A script name does not
substitute for the OS executable. L2 needs an ordered native start and native
connect on that instance, with the connect matching one independent full socket
tuple in its recorded window. L3 requires its network witnesses inside the run
and process observation bounds, with at least two distinct destination ports
corroborated by unambiguous native event-to-socket matches. Association needs
two corroborated ports. Witness verification applies the full canonical
threshold. Witnesses with usable inferred identity can participate in the
published proof subject to confidence/gap checks. They cannot provide native
association anchors.

Core can select an ancestor above the bound workload as the incident root.
L2/L3 writers observe their own process and omit the expected root pair. This
yields an unverifiable root while allowing independent process and socket
credit. A launcher that independently establishes the expected incident root
can provide the pair and its process observation. The team still needs to agree
which ancestors to observe and score in the live lab.

### Metrics and uncertainty

| Metric | Calculation |
|---|---|
| Process-node recall | Independently verified expected processes divided by all valid manifest process steps. Missing, ambiguous and unverifiable nodes stay in the denominator. Absent or ambiguous association yields N/A, as does an empty denominator. The counts still identify the number of independent expectations. |
| Relationship-edge precision | `VERIFIED_CORRECT` reported `PARENT_OF`, `ACCESSED_FILE` and `CONNECTED_TO` edges divided by unique reported claims of those types. Every edge gets a verdict. An empty denominator or any `UNVERIFIABLE` edge makes full precision N/A. When verified verdicts exist alongside unverifiable edges, the same fraction is shown as a conservative lower bound. |
| Expected-edge coverage | Unique verified manifest links divided by uniquely identifiable expected parent links and recorded file/socket occurrences. Unverifiable links receive no credit. Empty denominators or uncertain association yield N/A. |
| Root correctness | `CORRECT` if the reported ID equals the unique verified process for the manifest root PID and executable. A different ID yields `INCORRECT` once the expected ID is known. Unresolved root identity or incident ambiguity yields `UNVERIFIABLE`. No associated incident yields `MISSING_INCIDENT`. |

A parent edge needs both process identities and the independently recorded
child PPID. When the manifest shows PID reuse, the possible parent lifetime must
also be unique. A file edge compares the process, time window, exact path and
operation. Canonical relationships carry the file path in `to` and the
referenced file event supplies the claimed operation and time.

For network edges, compare the process, observed time window, protocol,
direction, source and destination addresses and ports. The connection
records sharing a usable network event reference and the network event supply
the reported tuple. A shared invalid reference cannot establish occurrence
identity. A linked connection's first-seen time must fit the known source
process lifetime, including any independently recorded wait bound, and agree
with the usable event timestamp. Network event timing must also fit known
process bounds when a connection record is absent. A native exit can
contradict a network event that uses PID/start-time fallback. The relationship's target must agree with the remote endpoint
(destination for outbound, source for inbound). Missing source port or other
fields prevent full verification. A contradiction on any independently
observed field can still establish an incorrect edge. The planned `target`
does not supply socket ground truth.

File evidence is matched to an independent occurrence by process, path,
operation and time before the edge target is compared. Separate out-of-scope
references do not supply occurrence credit.

File and socket observations cover designated activity. Other accesses in the
same window remain unverifiable. Contradictions can be graded when the claim
identifies a unique occurrence by observed path, operation and time, or a linked tuple
identifies the recorded socket. A binding cannot designate an occurrence for ground-truth scoring. For example,
a write in a recorded read window stays unverifiable even when bound to a read step.
The binding audit reports the predicate mismatch separately. A planned destination cannot establish occurrence.

Precision groups claims by type, source, target and verdict. A parent link has
one occurrence per pair. Verified claims use the independent manifest step or parent-child step pair
as its occurrence key. Other activity uses its distinct evidence references. Socket targets use normalized
IP addresses and numeric ports for every verdict.
All original rows remain traceable through their indices and duplicate markers.
The supported count includes unique verified manifest links with at least one
passing relationship-level audit. Incident-wide findings are reported separately.
`UNVERIFIABLE` covers missing independent facts, missing usable claim details,
ambiguous identity and activity outside observed slots. Unrepresented manifest
links appear in a separate list so missing edges remain visible even when
reported-edge precision is 100%.

**Known limit: L2 expected-edge coverage.** L2's three connections go to one
IP and port. The incident graph keeps one `CONNECTED_TO` edge per destination
on purpose, while `compare` expects one per connection. An edge with several
linked connections is `UNVERIFIABLE`, so L2 expected-edge coverage is 0/3 even
when the run is detected. This is a known limit, not a detection failure.

### Report format 3.0 (M7)

Format 3.0 adds enumeration values that a 2.0 consumer switching exhaustively
would misread: root classification `MIXED` and other-audit status
`LINKED_NO_RUN_ANCHOR`, run status `CONTEXT_ONLY` (association `CONTEXT_ONLY`) and
report status `COMPLETED_WITH_CONTEXT_ONLY_RUNS`. Every report carries `"3.0"` and a
`detection_rates` block. Single-incident results are otherwise unchanged; new fields
appear only when non-empty. With a record file the report also has
`suppression_record_input` and `suppression_record_breakdown`. One exception: an unassociated run whose verified process
has context evidence in a supplied incident now also gets `POSSIBLE_CONTEXT_REPEAT`
(reason `RECORDS_NOT_SUPPLIED` when no record file is given). Its status and metrics do
not change.

### Linked incidents (M7)

Core may continue an incident in a successor that names its predecessor in
`related_incident_ids`. Each incident is still audited on its own.

**Usable links.** A link is usable only if the successor names exactly one supplied
predecessor other than itself, on the same endpoint and OS, not on a cycle, and
every supplied version of the successor carries the same `related_incident_ids`.
The last condition is **provisional** until the Core owner confirms it: `[]` in one
version and `[P]` in another makes the link unusable
(`RELATED_INCIDENT_LINK_CHANGED`). Detection times never decide link order. Other
anomalies: `RELATED_INCIDENT_NOT_SUPPLIED`, `MULTIPLE_RELATED_INCIDENTS`,
`RELATED_INCIDENT_CYCLE`, `RELATED_INCIDENT_ENDPOINT_MISMATCH`, and the
informational `RELATED_INCIDENT_BRANCH`. They are listed in the top-level
`incident_links` section, present only when some supplied version names a
related incident.

**Identities.** Observation, claim, detection and grouping identities are kept
apart. An event observation's key is (process instance, event type, timestamp,
discriminator): the normalized 6-tuple, (path, operation), (PID, executable) or
the DNS query. A rule match's detection key is (rule, version, `matched_at_utc`,
bound observation keys). Copied events must match by `event_id` and content
exactly; the same `event_id` with different content is
`EVENT_ID_CONTENT_CONFLICT`. Keys are not rounded. A key held by two event IDs in
one incident is a collision (`OBSERVATION_KEY_COLLISION`) and is never used to
compare across incidents.

**Members.** A run's members are the incidents whose latest version holds an
*independent* anchor of it: a rule match whose detection key no earlier incident
of the same chain carries (`REPEATED_DETECTION_IN_LINKED_INCIDENT` otherwise). With
two or more members on one path of a usable chain, the run is `EVALUATED` with
`LINKED_INCIDENTS`; `incident` is the earliest member, for display only, and
`member_incidents` lists each member's version and audit. A link alone earns
nothing. Linked incidents between members that do not anchor the run are listed
in `linked_non_anchoring_incidents` and audited as `LINKED_NO_RUN_ANCHOR`. Anchors
on different branches (`LINKED_ANCHORS_ON_DIVERGENT_BRANCHES`) or joined only by
unusable links (`UNUSABLE_INCIDENT_LINK`) stay `AMBIGUOUS_INCIDENT`.

**Conflicts.** Two members conflict on a process, event or host connection only when
both give a value for the same identity and the values differ. Missing fields,
absent objects and different random IDs are not conflicts. A placeholder is a
weaker representation, so against a placeholder only the PID and executable are
compared. Two different known values there are a conflict. Core's "unknown" values
(PID `0`, executable `<unknown>`) count as missing. This placeholder rule is
**stricter than the design and pending the Core owner's confirmation**. A
conflicting object gives its dependent manifest step or claim no credit
(`CROSS_INCIDENT_CONFLICT`, run diagnostic `CONFLICTING_LINKED_REPRESENTATION`,
details in `cross_incident_conflicts`).

**Combined figures.** A manifest process step is verified at run level when one
member verifies it as X and every other member verifies X, misses it, or cannot
verify it **only** because X is a placeholder or has unknown timing there. Any
other reason (conflicting parent PIDs, a dispute in that member's own audit, a
lifetime conflict, an ambiguous candidate) makes the step unverifiable with
`CROSS_INCIDENT_CONFLICT`. Each member's edges are
compared against that run-level identity map, then grouped into claims (type,
source, normalized target). A claim correct in one member and incorrect in
another is `VERIFIED_INCORRECT` with `LINKED_CLAIM_VERDICTS_DIFFER` and earns no
coverage. A claim correct in one member and **disputed** in another is
`UNVERIFIABLE` with `reason_code: MEMBER_DISPUTES_CLAIM` and earns no coverage. A
member row disputes the claim unless it is `UNVERIFIABLE` only for missing evidence:
its reason is one of an explicit list in `linked.py` (`MISSING_EVIDENCE_REASONS`:
source or child not identified, manifest parent PID unavailable, no usable file or
network event, no or no identifying socket observation, socket fields missing), it
has no `reason_code`, and its member's own audit finds nothing on the edge except
`UNKNOWN_EVIDENCE_ID` or `RELATIONSHIP_PROCESS_MISSING` (the support is held by
another member). Any other or unknown reason or finding is a dispute. Precision and
coverage count each claim and each manifest link once.
`member_metrics` shows each member evaluated alone with today's rules; those
figures are informational and are not summed.

**Root.** Every member's root is graded against the run-level expected root
(`member_roots`). A member that does not contain the expected process is
`UNVERIFIABLE` (`EXPECTED_ROOT_NOT_IN_INCIDENT`); a disputed reported root is
`UNVERIFIABLE` (`ROOT_DISPUTED`). The run root is `CORRECT` only if some member is
correct and none incorrect (`ROOT_UNVERIFIABLE_IN_SOME_MEMBERS` when others are
unverifiable), `MIXED` when correct and incorrect members coexist
(`LINKED_INCIDENT_ROOTS_DISAGREE`), `INCORRECT` when only incorrect, otherwise
`UNVERIFIABLE`. `MIXED` never counts as correct.

### Shared incidents (M7)

When one incident version is selected for several runs, each run is scored
separately against its own manifest and gets `SHARED_INCIDENT` and
`sharing_runs` (manifest names in input order). Recall, coverage and root are
computed exactly as for a single run. A process verified for two of the runs is
listed in `shared_processes` with `SHARED_PROCESS`.

Edge precision for run A excludes an edge only when it is `UNVERIFIABLE` against
A for missing evidence alone (the same rule as for linked members; a disputed edge
stays in A's denominator) **and** `VERIFIED_CORRECT` against another supplied run
sharing the incident.
Each excluded edge is listed in `edges_attributed_to_other_runs` with every
justifying manifest (`justified_by`: name, SHA-256, verdict, manifest steps), and
`edge_precision.excluded_edges` gives their number (absent when zero). Incorrect
and unverifiable edges about another run stay in A's denominator as
`UNVERIFIABLE`. An edge incorrect for A and correct for another run stays
incorrect for A with `EDGE_VERDICTS_DIFFER_ACROSS_RUNS`. Omitting another run's
manifest therefore changes only A's unverifiable count, by the number of
excluded edges. `shared_incident_precision` counts each edge of the incident
once: incorrect if incorrect against any sharing run, otherwise correct if
correct against one, otherwise unverifiable.

### Context-only runs (M7)

A repeated run that Core added to an existing incident only as context is
`CONTEXT_ONLY`, never detected and never missed. It needs a **Core suppression
record**: M7 does not judge whether the engine would have suppressed the run. With no
record file no run can be `CONTEXT_ONLY`. Records follow revision 3 of the
suppression-record interface, agreed with Core's owner. It is a lab artifact, not a
contract object. Core produces records in PR #25 (A4b-B, not merged when this was
written). The test fixtures hold synthetic events and real output of that builder; the
other test records are synthetic. No record from a live lab run has been evaluated.

**Record file.** JSON lines, UTF-8: one record per suppressed detection, then one summary
line. Every key is present in a record (absent values are `null`):
`record_format_version` (`"1.0"`), `occurrence_id`, `producer` (`package`, `version`,
`git_sha`), `endpoint_id`, `os`, `rule_id`, `rule_version`, `root_process_instance_id`,
`counting_process_instance_id` (threshold rules only), `trigger_event_id`,
`matched_at_utc`, `bindings`, `bound_events` (per step: `event_id`, `event_sha256`, and
optionally the full `event`), `disposition` (`merged`, `duplicate`, `promoted`,
`rejected`, `dropped_capacity`, `unsupported`), `reason`, `incident_id`,
`incident_version`, `evidence` (`complete`, `partial`, `none`) and
`already_represented`.

- `event_sha256` is the SHA-256 of the published event as canonical JSON (sorted keys,
  no spaces, UTF-8, no NaN or infinity).
- `occurrence_id` is the same digest of `endpoint_id`, `rule_id`, `rule_version`,
  `root_process_instance_id`, `counting_process_instance_id`, `trigger_event_id`,
  `matched_at_utc` and `bindings`. M7 recomputes it.
- The summary is `{"kind": "summary", "records": n, "recording_failures": k}`, optionally
  with all three of `lost`, `pending` and `write_failed`, which then sum to `k`.

**Exit 2** means a malformed file or a record that contradicts itself, never a
disagreement with the supplied incidents:
- the file: invalid JSON or encoding (a half-written last line included), a line that is
  neither record nor summary, a summary that is not last or not unique, a partial or wrong
  breakdown;
- one record: a missing or extra key, a malformed digest or id, `bound_events` that do
  not match `bindings`, an `occurrence_id` its own fields do not give, a carried `event`
  that is not a `HostEvent` with its entry's id and digest, or a `matched_at_utc` the
  carried events contradict (one is later, or all are carried and the latest differs);
- two records: one `occurrence_id` with different content (exact duplicate lines
  collapse).

A well-formed record whose digest, root, time or version disagrees with the supplied
incidents earns no credit and gets a reason code.

**Complete.** `suppression_record_input` lists name, SHA-256, record lines, occurrences,
failures and `records_file_complete`: exactly one summary line, last, whose `records`
equals the record lines and whose `recording_failures` is 0. A file without a summary (a
killed run) is incomplete, and the absence of a record in it is not trusted.

**Unverifiable records** (policy decided by Core's owner). A record M7 cannot verify earns
no credit and gets a reason code; a later incident version is never used instead of the
named one. It affects other rows only if it could have claimed credit, and then only the
`CONTEXT_ONLY` rows of its own `endpoint_id` and `rule_id`, which become provisional. There
is no whole-file distrust.

- Unverifiable: an unknown record format, disposition, evidence value or rule; a digest or
  root that does not match; an event, version or incident that is not supplied, or no
  version named; and, as M7 reads "cannot verify", another endpoint or OS, unusable event
  roles, a wrong trigger, matched time or counting process, or failed binding checks. A
  record that verifies but ties no run, or holds no context event, is not unverifiable.
- It affects nothing when its disposition is `promoted`, `rejected`, `dropped_capacity` or
  `unsupported`, or its evidence is `partial`, `none` or null.
- `uniqueness_effect`: `COULD_HAVE_CLAIMED_CREDIT` (`merged` or `duplicate`, `complete`) or
  `ASSUMED_POSSIBLY_CREDITING` (unknown values, so M7 cannot tell and fails closed;
  `reason_detail` says so). An unknown record format is always assumed: its disposition
  and evidence cannot be relied on.
- `suppression_record_input.unverifiable_records` counts the records with an effect.

**Provisional rows.** A `CONTEXT_ONLY` row is provisional (`provisional: true`) when the
file is incomplete (`RECORD_FILE_INCOMPLETE`), or when an unverifiable record of its
endpoint and rule has an effect (`UNVERIFIABLE_RECORD_IN_SCOPE`, listed in
`unverifiable_records_in_scope`). Its record's `reason_code` is `CONTEXT_ONLY_PROVISIONAL`
with `uniqueness_certified: false`. A provisional run earns nothing that depends on C5
uniqueness: it does not share its incident with the detected run, and it stays in both
detection rates' denominators. The incomplete-file rule is `CREDIT_FROM_INCOMPLETE_FILE`
in `context.py`.

**Metric annotations.** Each figure is calculated once; these add a label, no second value.
- `provisional_rows`: the number of provisional rows (present with a record file).
- `detection_rate_context_only_excluded.provisional`: a provisional run stayed in this
  denominator. `provisional_context_only_runs` gives how many, per session and scenario;
  the excluded-rate object carries the same count next to `provisional: true`.
- `edge_precision.provisional` (and `shared_incident_precision.provisional`) of a detected
  run: its incident holds a provisional context-only run, which was not allowed to share
  it. The label is set whether or not sharing would have changed the figure.
- The headline rate, `detection_rate_context_only_counted_as_not_detected`, is never
  affected or labelled.

**Per record.** `suppression_record_breakdown` (and a table in the Markdown) shows each
record's disposition, evidence as Core recorded it, whether it gave credit, and
`reason_code`: `CONTEXT_ONLY_CREDIT`, `CONTEXT_ONLY_PROVISIONAL`, one of the `RECORD_*`
reasons below,
`NO_MATCHING_RUN`, `CONTEXT_RECORD_TIES_MULTIPLE_RUNS`,
`MULTIPLE_CONTEXT_REPRESENTATIONS`, `RECORD_FILE_INCOMPLETE`,
`REPEATS_DETECTED_RUN` or `RUN_ALREADY_ANCHORED`. Unknown values are listed in
`unknown_values`.

**Diagnostic fields (rev 3 section 6a, class 5).** `reason` and `producer.package` /
`git_sha` are shown as `core_reason` and `core_producer`, as untrusted text: backslashes and
every non-printable character (newline, escape sequences, NUL, line and bidi controls) are
shown as visible escapes, and the text is cut to 200 characters (80 for `producer`) with its
true length. They are never read by any decision. A wrong JSON type is exit 2; a wrong value
(a `reason` over 500 characters, a `git_sha` that is not 40 hex or `unknown`,
`already_represented` on a promoted record) is no error, earns no credit and never makes a
row provisional. `suppression_record_input.diagnostic_field_oddities` only counts such
records and says which field.

**C1-C5.** A run is `CONTEXT_ONLY` only if a record:
1. names its endpoint, OS and scenario rule, with a canonical rule version,
   disposition `merged` or `duplicate` and `evidence: complete` (C1);
2. names a supplied incident version in which every bound event is published with the
   record's digest, at least one in the `context` role (C2). Only that exact version is
   checked: a later one may have dropped context, so it is never used instead. The
   record's root must equal that version's root;
3. has its trigger among the bindings, `matched_at_utc` equal to the latest bound event
   and a counting process exactly when the rule is a threshold rule, passes the binding
   checks (type, predicates, lineage, witness set) as one more rule match, and passes
   the run's association test on its **context** events alone (C3);

and the run has no anchor anywhere (C4). Several records may tie one run if they all
name the same incident (C5). Records placing the run in different incidents
(`MULTIPLE_CONTEXT_REPRESENTATIONS`), or one record tying two unanchored runs or an
unanchored and an anchored one (`CONTEXT_RECORD_TIES_MULTIPLE_RUNS`), leave the
unanchored runs `AMBIGUOUS_INCIDENT`. A record never anchors a run and never changes an
anchored run. A record tying only a detected run is counted in its
`own_repeat_records`.

A `CONTEXT_ONLY` row has `detection_credit: false`, `context_incident`,
`context_records`, `suppression_records` (file, line, occurrence and match details),
`context_tie` (checked version, context steps, reused matched steps) and root
`UNVERIFIABLE` with `reason_code: CONTEXT_ONLY_RUN`. Its top-level recall, precision
and coverage stay N/A.

`context_reconstruction` is **informational** and never counted (M13 reads only
`EVALUATED` rows). It scores the run's manifest against the latest version of its
context incident: `process_recall`, `edge_precision`, `expected_edge_coverage`,
`processes`, `relationships` and `unverified_expected_relationships`, plus
`sharing_runs`, `edges_attributed_to_other_runs` and `edge_verdicts_differ_across_runs`
when they apply.

A `CONTEXT_ONLY` run that is not provisional is one of its context incident's sharing runs
(design §5). The
detected run in that incident therefore gets `SHARED_INCIDENT` and `sharing_runs`. Its
precision excludes the edges that are `UNVERIFIABLE` for it and `VERIFIED_CORRECT` for
the context-only run, listed in `edges_attributed_to_other_runs`. The context-only
run's precision likewise excludes the detected run's proven edges. The detected run's
status, recall, coverage and root never change. An edge incorrect for the context-only
run stays `UNVERIFIABLE` in the detected run's precision.

**`POSSIBLE_CONTEXT_REPEAT`.** An unassociated or missing run whose verified process
has `context` evidence in any supplied incident version (not only the latest: under
A4b-B a later version can drop context an earlier one held) keeps its status and gets
this diagnostic, with `possible_context_repeat_reason`. So does such a run when a record
names an unsupplied version and a later supplied version still holds the run's process
(used for the flag only). The reasons:
- `RECORDS_NOT_SUPPLIED`;
- `NO_SUPPRESSION_RECORD` (a complete file with no record for that rule and endpoint);
- `RECORDS_INCOMPLETE` (the file cannot vouch for absence, or its credit is withheld);
- otherwise the furthest condition any such record reached, in this order:
  `RECORD_VALUE_UNKNOWN`, `RECORD_RULE_UNKNOWN`, `RECORD_DISPOSITION_NO_CREDIT`,
  `RECORD_EVIDENCE_INCOMPLETE`, `RECORD_NOT_IN_INCIDENT`,
  `RECORD_NAMED_VERSION_NOT_SUPPLIED`, `RECORD_VERSION_LACKS_EVIDENCE`,
  `RECORD_EVENT_DIGEST_MISMATCH`, `RECORD_ROOT_CONTRADICTS_INCIDENT`,
  `RECORD_NOT_TIED`.

A run whose record says `complete` where M7 finds a bound event missing or different
also gets `RECORD_EVIDENCE_DISAGREES`. The ordering rule is **provisional** and names
the reason only, never a status or metric.

**Lab writer.** `endpoint-linux/tools/suppression_record_writer.py` writes the file in an
isolated lab run. It imports nothing from Core; the lab script passes it a builder with
recording enabled (`max_suppression_records` above 0) and the producer metadata.

```python
with SuppressionRecordWriter(path, builder, producer) as records:
    ...  # feed events to the builder
    records.drain()  # often enough that Core's buffer never evicts
```

- `path` must not exist.
- Exact duplicate records are written once. The same `occurrence_id` with other content
  keeps the first line and counts the second in `write_failed`.
- `records` counts the lines actually written. `lost` is the builder's loss count since
  the last summary (pass the previous writer's `lost_total` as `lost_before`), `pending`
  the count at close, so freeze and publish the last versions before leaving the block.
- The summary is written last, on an error exit too. It describes the recorder, not
  whether the lab run finished.
- If a Core call fails, the summary has no breakdown and a non-zero
  `recording_failures`.
- A killed process leaves no summary, so M7 reads the file as incomplete.

**Detection rates (M13).** `detection_rates` gives, for the session and per scenario,
two rates side by side with their counts:
- `detection_rate_context_only_counted_as_not_detected`, detected / supplied. This is
  the strict rate, labelled "recommended official (pending team confirmation)".
- `detection_rate_context_only_excluded`, detected / (supplied − context-only). This is
  informational. Provisional context-only runs are not subtracted; they are counted in
  `provisional_context_only_runs`, also inside this object when it is non-zero.

Detected means `EVALUATED`. `status_counts` sums to the supplied runs.

### Evidence integrity

The L2/L3 audit reports a separate verdict on published rule witnesses. It
checks applicable rule metadata, usable matched references, event predicates,
process scope and lifetime, and window and match timing. For NX-LIN-002 it also
checks one destination group and the required number of distinct ports.
Replayed evidence can contribute at most once per bound event ID. Multiple
events for one port count as one distinct value. Full rule execution and
acquisition provenance remain unverified. A valid L3 witness set can support
detection while expected-edge coverage still shows later sockets missing from
the first A4a incident.

An ancestry observation is definitive only when it is attributed natively
and the incident identifies its process as a non-placeholder node.
Missing event identity metadata can be compatible with native attribution on
a resolved node. It does not establish native identity on a placeholder.
A cited event of a placeholder can still support an inferred edge that names
the exact parent, subject to the usual reference and gap checks.

The audit checks every reported relationship including `RESOLVED`. It verifies
that references resolve uniquely, embedded IDs and endpoint scope agree,
and events support the relationship type, process and target. Network
connections must agree with their referenced connection events, including
tuple, direction and first-seen time. Rule bindings must point to matched
evidence of the canonical step type available by the reported match timestamp.
The audit checks static predicates and required lineage against canonical rule
metadata. It follows published, evidence-backed parent edges for `child_of`
and `descendant_of`, applying the configured depth and self-inclusion rules.
For `same`, it compares the bound process identities. Missing support produces
`RULE_LINEAGE_UNVERIFIABLE`. Contradictory native evidence produces
`RULE_LINEAGE_MISMATCH`. Full rule-match semantics remain unverified. Unknown versions or unavailable metadata yield a finding.
An identical replay is indexed once. Conflicting native identity, parent or
lifetime observations make dependent identities and references unusable. A procFS
snapshot supplies no native start time. A recorded wait bounds termination from
above, while an ordinary window end alone supplies no such bound.

A trustworthy child start that names the exact parent supports an observed
parent edge. A Linux non-start event naming that parent supports an inferred
edge with an ancestry gap. A usable PID/start-time fallback citation also needs
an identity-inference gap. Numeric PPID alone does not establish a parent
instance. Non-positive PPIDs represent unknown values.

Placeholder or fallback identity anywhere in the incident caps confidence at
medium. Missing or contradicted required parent lineage caps it at low. Other
ancestry gaps on the matched path can cap it at medium. An unknown or
placeholder root parent requires a `PARENT_NOT_OBSERVED` gap without a
confidence penalty by itself. A native event can name a root parent outside the
incident. Equal usable process-instance IDs satisfy `same` even with
PID/start-time fallback, which retains the identity gap and confidence cap.

Evidence findings and reconstruction verdicts answer different questions.
Reconstruction compares reported claims with the independent manifest.
An edge without an acceptable citation cannot establish rule lineage or
increase the verified-and-audited relationship count.

## Test with fixtures

```bash
python tools/validate_fixtures.py
PYTHONPATH=endpoint-linux python -m pytest -q endpoint-linux/tests/test_eval.py
PYTHONPATH=endpoint-linux python -m pytest -q tests/ endpoint-core/tests/ endpoint-linux/tests/
ruff check endpoint-linux/nexus_eval endpoint-linux/tests/test_eval.py
black --check endpoint-linux/nexus_eval endpoint-linux/tests/test_eval.py
```

```bash
PYTHONPATH=endpoint-linux python -m nexus_eval compare \
  --incidents contracts/fixtures/incident_linux_l1.json \
  --manifests endpoint-linux/tests/data/eval/l1-synthetic-manifest.json \
  --out /tmp/nexus-m7-example.md \
  --json-out /tmp/nexus-m7-example.json \
  --provenance synthetic
```

The example manifest was authored for the canonical historical fixture, whose
file path and timing differ from current L1 captures. The synthetic example
scores 4/4 processes, 5/5 edges, correct root and zero evidence findings.
These fixture scores demonstrate the harness.

## Run against mock server

Save the canonical `incident` object from a previously exported mock server
view and pass the saved file to `compare`. For multiple views, save a list
containing the `incident` object from each. The same offline input path applies
to future gateway exports that use the canonical contract.

## Run in the lab

Use saved manifests from actual runs with their corresponding canonical
incidents. Keep genuine recordings and reports with recorded provenance.
For the graduation evaluation, repeat each genuine scenario three times and
summarize the per-run measurements with the mean and range. Follow the
[project evaluation plan](../../docs/07-DEMO-AND-EVALUATION.md).

M7 results cover Linux endpoint reconstruction and evidence. Gateway
correlation, live ML, detection rates and latency require future integration.
Real performance claims require genuine recordings and the automatic A3/A4
path. Manifest launch and wait bounds describe windows on the endpoint clock.
The current writer sometimes omits socket data and does not provide a
wall-clock conversion for `start_ticks`.

Report format 3.0 records caller-declared provenance and acquisition verification separately. Live measurements require retained independent manifest and sensor acquisitions, run-to-export linkage, endpoint and clock records, and capture hashes with a trusted acquisition record. M7 computes input hashes and does not authenticate the acquisition.

### Recorder harness output

A [recorder harness](../README.md#recorder-harness) run folder holds
everything M7 needs. Give it to M7 after the run has finished:

```bash
mkdir "$RUN/m7"   # M7 does not create output folders
PYTHONPATH=endpoint-linux python3.11 -m nexus_eval compare \
  --incidents "$RUN/incidents.json" \
  --manifests "$RUN/manifests" \
  --suppression-records "$RUN/records.jsonl" \
  --out "$RUN/m7/report.md" --json-out "$RUN/m7/report.json" \
  --provenance replayed
```

- `--incidents` takes ONE JSON file: one `Incident` object or a JSON list of
  them. The harness's `incidents.json` is that list.
- `--provenance` is one of `replayed`, `measured`, `synthetic` or
  `unspecified` (the default). Use `replayed` for a measured lab capture
  replayed through the harness and `synthetic` for synthetic events; `run.json`
  names the value for its run (`run.m7_provenance`). `measured` is for
  incidents a running agent produced.
- Provenance is what the caller declares. The report always says
  `acquisition_verified: false`.
- If the run's `run-status.json` says INCOMPLETE, quote the M7 report together
  with that label and its reasons.

## Correlation evaluation (`correlation`, docs/07 section 2.3)

`correlation` scores saved server incident views against the same scenario
manifests. It is offline: it reads files, adds no server route and changes no
contract. `compare` is unchanged. `test_eval_correlation.py` checks the SHA-256
of its reports for five fixture cases against `compare-golden.sha256.json`, which
unmodified `origin/main` (`ada429f`) produced. `tests/compare_golden.py` explains
how to reproduce those digests from a pristine export of that commit.

### Run

```bash
PYTHONPATH=endpoint-linux python3.11 -m nexus_eval correlation \
  --views ./views \
  --manifests ./manifests \
  --time-tolerance-seconds 2.0 \
  --out corr.md --json-out corr.json \
  --provenance measured
```

- `--views` is one JSON file (a `ServerIncidentView` or a list of them) or a
  directory of immediate `*.json` files sorted by name. Each view passes the
  shared `server_incident_view` schema and the strict `ServerIncidentView` model.
  The embedded incident gets the same checks as `compare --incidents`.
- **One view per incident.** A second view of the same `incident_id`, of any
  version and even an identical copy, is refused with `DUPLICATE_INCIDENT_VIEW`
  (exit 2). Snapshots are never merged.
- `--time-tolerance-seconds` is required, with no default. It is printed in both
  reports.
- `--provenance`, the exit codes (`0`, `2`, `3`), the output-collision checks and
  the staged report writes are the same as for `compare`.

### Which view belongs to which run

Run association is `compare`'s, computed on the views' embedded incidents and
used as is. A run with no associated incident is `VIEW_MISSING`. An ambiguous or
insufficient association is `RUN_NOT_ASSOCIATED`. In both cases the run's
expected connections stay in the denominators. Linked incidents are scored
together. Each expected manifest connection is tied to an incident connection
with the same full tuple, owned by the process that `compare` verified for the
step, and first seen inside the step's exact window (both endpoint clock). The
expected tuple always comes from the manifest. The gateway record of a match is
compared with the manifest, never with the incident.

### Expected connections

- L2/L3: every socket observation step, which the writer records only for an
  established attempt. An established attempt without a socket step is
  `GROUND_TRUTH_INCOMPLETE`.
- L1: a curl-observed connection step with `http_status` 200. Without HTTP 200,
  or with a missing tuple field, the step is `GROUND_TRUTH_INCOMPLETE`.
- Refused, timed-out, error and unknown attempts are not expected. They are
  listed separately and never counted.
- **Listeners.** L2 needs a listener on `192.168.20.10:9000`, and L3 needs
  listeners on ports `9100`-`9129`. Without them every attempt is refused, no
  connection is expected, and coverage, precision and ambiguity rate are N/A
  ("not available"), not 0 %. Check the `not_established_attempts` counts before
  you quote a figure.

Each expected connection gets one outcome: `MATCHED`, `AMBIGUOUS`,
`ANALYST_PINNED`, `PENDING`, `UNMATCHED`, `NO_CORRELATION_ROW`,
`CONNECTION_NOT_IN_INCIDENT`, `CONNECTION_UNVERIFIED_IN_INCIDENT`,
`CONNECTION_JOIN_AMBIGUOUS`, `CONNECTION_CLAIMED_BY_SEVERAL_RUNS`,
`MEMBER_VIEWS_DISAGREE`, `GROUND_TRUTH_INCOMPLETE`, `VIEW_MISSING` or
`RUN_NOT_ASSOCIATED`. Every outcome stays in the denominator.

### Metrics

| Metric | Calculation |
|---|---|
| Coverage | `MATCHED` / expected |
| Precision | automatic matches whose gateway record (found in `network_evidence` by `gateway_connection_id`) agrees with the manifest's full tuple and whose `first_seen_utc` is within the manifest window ± tolerance / judged automatic matches in the associated incidents: every credited match, plus every uncredited match that took a manifest connection's gateway record (`MATCHED_NOT_IN_MANIFEST`) |
| Ambiguity rate | (`AMBIGUOUS` + `ANALYST_PINNED`) / expected |

- Precision counts an uncredited automatic match as an error only when the
  server took a manifest connection's gateway record for another host
  connection. When the evaluator, not the server, failed to join a match to the
  manifest, the match is left out of both sides of precision. The cases are
  below.
- An automatic match that ties to exactly one refused, timed-out, error or
  unknown manifest attempt is `MATCHED_UNSUCCESSFUL_ATTEMPT`. The tie needs the
  attempt's verified process, its destination IP and port, and a first-seen time
  inside the attempt window, and that attempt must fit no other incident
  connection. The attempt was real, so this is not a wrong match. It has its own
  count (`matched_unsuccessful_attempts`) and is outside both sides of precision.
- Any other automatic match that ties to no manifest connection (including a
  non-unique attempt tie) is `MATCHED_NOT_IN_MANIFEST`, counted in the precision
  denominator and never as correct, only if it took a manifest connection's
  gateway record in that run. That is the case in either of these situations:
  - Its `gateway_connection_id` is the one credited to a `MATCHED` connection.
  - Its gateway record has an expected connection's full tuple, with a
    first-seen time inside that window ± tolerance, and that expected
    connection has its own tied incident connection (one, or several when the
    join is ambiguous).

  Otherwise it is `MATCHED_NOT_JUDGED`, outside both sides of precision, with
  its own count (`matched_not_judged`), the gateway tuple and a reason listed.
  There are two cases:
  - The gateway record belongs to no manifest connection of the run, for
    example an unrelated DNS lookup.
  - The gateway record fits an expected connection (`fits_expected`) that has no
    tied incident connection (`CONNECTION_NOT_IN_INCIDENT`,
    `CONNECTION_UNVERIFIED_IN_INCIDENT` or `GROUND_TRUTH_INCOMPLETE`). The match
    is then probably that very connection, which the evaluator could not tie,
    for example when the Tetragon time falls 1 ms outside the exact `connect()`
    window.
- An automatic match that ties to an expected connection but is not credited is
  `MATCHED_JOIN_UNRESOLVED`. That happens when the expected connection's
  outcome is `CONNECTION_JOIN_AMBIGUOUS`, `CONNECTION_CLAIMED_BY_SEVERAL_RUNS`
  or `MEMBER_VIEWS_DISAGREE`. The match is in the manifest, so it is not an
  error. The evaluator can't say which step it is, so it is outside both sides
  of precision.
  - It has its own count, `matched_join_unresolved`, shown next to precision.
  - `join_outcomes` and the reason name the outcomes, and `tied_to` names the
    steps.
  - If its gateway record is also credited to a different `MATCHED`
    connection, the entry has a `gateway_note` saying so.
    `matched_join_unresolved_gateway_credited` counts those entries. This is
    information only and doesn't change precision.
- In pooled figures (per scenario and total) each connection counts once. A
  connection judged in one run and left out in another counts as judged only.
- **Known limit: one connection in two linked incidents.** If two linked
  incidents hold the same connection and only one copy ties to the manifest
  step, the other copy is untied. When it carries the gateway id credited to
  the tied copy, it counts as a precision error (`MATCHED_NOT_IN_MANIFEST`).
  Seen with synthetic data only.
- **Left out of the metrics.** Every connection and attempt that no metric counts
  is listed under `outside_metrics`, with its count and state per category:
  `MATCHED_NOT_JUDGED`, `MATCHED_JOIN_UNRESOLVED`, `MATCHED_UNSUCCESSFUL_ATTEMPT`,
  `ANALYST_PIN_NOT_IN_MANIFEST`, `NOT_MATCHED_NOT_IN_MANIFEST` (ambiguous,
  pending, unmatched or no correlation row) and `NOT_ESTABLISHED_ATTEMPT`
  (refused, timeout, error or unknown). The Markdown shows them as a table.
- Analyst pins (`matched` with `basis: inferred`) are listed separately. They are
  never automatic matches. For coverage and ambiguity they count as ambiguous,
  and they are kept out of precision.
- Other precision verdicts: `TUPLE_DISAGREES`, `TIME_OUTSIDE_TOLERANCE`
  (`delta_ms` to the window bound), `TIME_DOES_NOT_IDENTIFY_OCCURRENCE` (port
  reuse: the time also fits another step with the same tuple),
  `GATEWAY_RECORD_MISSING_FROM_VIEW`, `GATEWAY_RECORD_DUPLICATED_IN_VIEW` and
  `MATCHED_WITHOUT_GATEWAY_ID`.
- A zero denominator is N/A (`null`), never 0 % or 100 %. Counts are shown next to
  every ratio, per run, per scenario and in total. Each scenario also gets the
  mean, min and max of its per-run values, with the number of runs that had none.
- Pending time and end-to-end latency are reported as "not measured". Noise is
  not evaluated.
- `clock_offset_applied_ms` is printed when the view has it. No time is
  corrected.

### Test with fixtures

```bash
PYTHONPATH=.:endpoint-linux python3.11 -m pytest -q endpoint-linux/tests/test_eval_correlation.py
PYTHONPATH=endpoint-linux python3.11 -m nexus_eval correlation \
  --views contracts/fixtures/server_incident_view_linux_l1.json \
  --manifests endpoint-linux/tests/data/eval/l1-synthetic-manifest.json \
  --time-tolerance-seconds 2.0 \
  --out /tmp/nexus-corr-example.md --json-out /tmp/nexus-corr-example.json \
  --provenance synthetic
```

The fixture example scores coverage 1/1, precision 1/1 and ambiguity 0/1. That
is a synthetic demonstration of the harness, not a result.

### Run against mock server

`python tools/mock_server.py --port 8000` serves fixture data. Save a view with
`curl -s -H "Authorization: Bearer $NEXUS_TOKEN" http://127.0.0.1:8000/api/v1/incidents/<incident_id> > views/<name>.json`
(the mock token is in `tools/mock_server.py`) and use `--provenance synthetic`. A mock-server view is fixture data, not
integration.

### Run in the lab

**Saving views.** For each incident, poll `GET /api/v1/incidents/{id}` until the
incident version stops changing and no correlation is `pending`, up to a maximum
wait that you state in advance (for example 10 minutes, the server's
`PENDING_RETRY_SECONDS`). If the limit is reached, save the view anyway. The
report then shows how many connections are still `PENDING`, so nothing is
hidden. Core appends later connections as new versions (L3: 15, 20, 25 and then
30 connections in the synthetic test), and the server correlates every
connection of each new version, so an early view shows fewer connections or
`PENDING` rows. For L3, coverage below 30/30 means an early view or a loss, not
the design.

Name each file with the run, the incident version and the UTC save time, for
example `L3-run1-v4-20270104T101500Z.json`. Save one view per incident.

**Run evidence.** Record, next to the views, manifests and both reports:
- each view's file name, incident version and UTC save time;
- the maximum wait, and whether it was reached with correlations still pending;
- the server's `MATCH_TOLERANCE_SECONDS` and the `--time-tolerance-seconds`
  used here.

**Listeners.** L2 and L3 need their receivers (see above), or every attempt is
refused and the ratios are "not available".
