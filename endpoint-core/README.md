# endpoint-core (`nexus_endpoint_core`)

OS-agnostic core shared by the Linux and Windows agents (`docs/01-ARCHITECTURE.md` section 2.2). Input: `HostEvent`
objects from an adapter. Intended output: `Incident` and `ResponseResult` objects. **Incidents are produced only by the
partial A4a builder** (one per fresh detection, nothing persisted or sent); `ResponseResult` is not produced yet.
Contracts are imported from `nexus_contracts`, never re-defined here.

## Status
Tasks A1, A2, A3a, A3b (phases 1 and 2) and A4a are in the package. It is a set of library building blocks, **not a
working agent or a complete detection pipeline**.

**Implemented and tested**
* A1, `graph.py`: the process graph.
* A2, `rules.py`: rule loading, validation and pre-compilation.
* A3a, `engine.py` and `predicates.py`: the rule engine's startup policy and per-event safeguards, evaluation of
  `kind: single` rules, root selection, event-id deduplication and suppression.
* A3b phase 1, `engine.py`: evaluation of `kind: sequence` rules with bounded candidate state and a bounded search
  ([Sequence rules](#sequence-rules-a3b-phase-1)).
* A3b phase 2, `engine.py`: evaluation of `kind: threshold` rules with `scope: process`, using bounded, thinned witness
  sets ([Threshold rules](#threshold-rules-a3b-phase-2)).
* A4a and A4b-B, `incident.py`: contract-valid incidents published through frozen versions, aggregated by root
  (several rule matches per incident), with repeats added as context, orphan promotion and capacity rollover
  ([Incident builder](#incident-builder-a4a), [Aggregation](#aggregation-a4b-b)). **Partial by design**: no context
  added after the match from events that are not detections (A4b-C); not exported from the package.
* A5-1, `store.py`, `publisher.py`, `transport.py`: the durable store, the publisher and the delivery half of the transport
  ([Durable publication](#durable-publication-and-delivery-a5-1)). Library blocks only; not exported from the package.
* A5-2, `config.py`, `clock.py`, `telemetry.py`, `runtime.py` and the heartbeat in `transport.py`: environment configuration,
  verified HTTPS, heartbeat with clock offset, store telemetry and the runtime **interface**
  ([Configuration, heartbeat and telemetry](#configuration-heartbeat-and-telemetry-a5-2)).
* A8, `agent.py`: the agent runtime that wires a sensor adapter to all of the above ([Agent runtime](#agent-runtime-a8)).
  Tested offline with a stand-in adapter only; not exported from the package.

**Implemented, with limitations that matter**
* Threshold rules with `scope: lineage(N)` are disabled at startup (fail closed): the scope has no agreed meaning.
* Threshold state is bounded at 40,960 witness events by default (about 100 MiB in a synthetic worst case, see
  [Threshold rules](#threshold-rules-a3b-phase-2)). The defaults have not been measured on lab sensors.
* `regex` predicates fail closed because no approved regex backend exists.
* Known limits of the [graph](#known-limitations-of-the-graph), the
  [rule loader](#known-limitations-and-open-questions-a2) and the [engine](#known-limitations-of-the-engine).

**Not implemented**
* Later context enrichment of an incident from non-detection events (A4b-C), response gate and command polling (A6),
  the threat-intelligence hash list and replay (A9). See `docs/01-ARCHITECTURE.md` section 2.2 and
  `docs/06-SIX-WEEK-PLAN.md`.
* **Live integration is not proven.** No test feeds a real Linux or Windows sensor's output to the engine.

## Detection coverage today
> **Single, sequence and threshold rules detect** on synthetic events. `strict=True` checks that startup is safe and
> that no rule was disabled or rejected; it does not prove that a live sensor feeds the engine.

| Shipped rule | OS | Kind | Evaluated now |
|---|---|---|---|
| `NX-ANY-001` | linux, windows | single | yes, see below |
| `NX-LIN-001` | linux | sequence | yes |
| `NX-LIN-002` | linux | threshold | yes |
| `NX-LIN-003` | linux | sequence | yes |
| `NX-WIN-001` | windows | sequence | yes |
| `NX-WIN-002` | windows | single | yes |
| `NX-WIN-003` | windows | threshold | yes |

* Of the shipped rules that apply to each OS, **Linux evaluates 4 of 4** and **Windows 4 of 4**.
* `NX-ANY-001` needs the boolean `attributes.ti_hash_hit: true` on a `process_start`, set before `graph.apply`.
  Nothing in this repository populates it yet: the agent runtime does not fetch the hash list, so this rule never fires.
* **Linux:** `NX-LIN-001` and `NX-LIN-003` now detect on synthetic events and on the `NX-LIN-001` fixture, but **automated
  Linux detection is still not proven end to end**: `endpoint-linux/` does not start the agent runtime yet, and no
  test runs real Tetragon output through it. **Windows:** `endpoint-windows/` starts the agent with
  the Sysmon adapter, tested with synthetic Sysmon XML only: no real Sysmon has fed it yet.
* A rule that uses `regex` is disabled (and `strict=True` refuses to start) unless an approved, time-bounded backend
  is passed. `RegexBackend` is only the interface: **no implementation exists**. No shipped rule uses `regex`.

## Install (Python 3.11+, from the repository root)
```powershell
python -m venv .venv ; .venv\Scripts\activate          # Linux: . .venv/bin/activate
pip install -e .                                       # nexus_contracts first: it is not on PyPI
pip install -e "./endpoint-core[dev]"
```

## Run
There is nothing to start: this is a library with no executable (see the engine's [usage example](#usage-example)).
The library reads its configuration from the environment (`.env.example`).

## Test with fixtures
```powershell
pytest endpoint-core            # needs the editable install above; no path tricks
pytest -q tests/                # contracts/tools tests (what a bare `pytest` at the root runs)
python tools/validate_fixtures.py
```
**A successful `validate_fixtures.py` does not mean the rule fixtures were executed.** It runs them only if
`nexus_endpoint_core.replay` can be imported, and that module does not exist yet (A9). Until then it prints
`nexus_endpoint_core not installed; rule fixtures schema-checked only`, even with the package installed, and still
exits successfully: the events in `contracts/fixtures/rules/` are checked against the schema and the models, and the
expected rule matches are not run. Its ML feature-parity check is likewise skipped when `nexus_ml` is not installed.

What the package's own tests do with the rule fixtures:
* only `NX-LIN-001` and `NX-WIN-001` have them; both are sequence rules;
* `tests/test_engine_sequence.py` replays both through the engine and checks the expected bindings, root and processes
  from their `.expect.json`, replays the `NX-LIN-001` events out of order, and checks that the benign set does not
  fire. This is the package's own test, **not** the validator's fixture replay, which is still skipped;
* the graph tests build graphs from the events, and the predicate tests check that each step is satisfied by exactly
  its expected event. The single rules and `NX-LIN-003` have no fixture and are tested with events built in the tests.

CI (`.github/workflows/ci.yml`) uses Ubuntu and Python 3.11 and also runs the Linux endpoint tests, which need Linux.

**Recorded CI result.** GitHub Actions passed on commit `0a5f4d9`, both on the branch and merged with `main`
(2026-11-26, Ubuntu, Python 3.11): 792 `endpoint-core` tests, 27 repository tests and 103 Linux endpoint tests. These
counts are a snapshot of that run; for later commits, see the checks on the commit or pull request.

* The Linux endpoint tests use recorded Tetragon samples and synthetic data. Passing them is **not** a test against a
  live Tetragon sensor or a real endpoint, and none of them feeds the adapter's output to the rule engine.
* Rule fixture replay and the ML feature-parity check were **skipped** in those runs, as described above.

## Run against the mock server, run in the lab
Delivery and the heartbeat can be run against `tools/mock_server.py`
([Durable publication](#durable-publication-and-delivery-a5-1),
[A5-2](#configuration-heartbeat-and-telemetry-a5-2); set `NEXUS_ALLOW_INSECURE_HTTP=1` for its `http://` URL); the tests
do delivery in-process. The [agent runtime](#agent-runtime-a8) connects an adapter to the engine, the builder, the
publisher and the deliverer, but **there is no lab run of the whole chain**: `endpoint-linux/` does not start it yet.

## Process graph (`nexus_endpoint_core.graph`)
```python
from nexus_endpoint_core import ProcessGraph, format_utc, parse_utc
g = ProcessGraph(retention_seconds=600, max_nodes=50_000, max_events=100_000,
                 max_events_per_node=2_000, auto_gc_interval=1_000, clock=None)
node = g.apply(host_event)        # -> ProcessNode, or None for the exit of a process never seen
g.ancestors(id, max_depth=5); g.descendants(id, max_depth=5, since=None)
g.lineage_contains(candidate, root, max_depth, include_self=False)
g.events_for(node_ids, types, window=(lo, hi)); g.gc(now=None)
```
`graph.ProcessNode` is the runtime node (children, event references). It is not the contract
`nexus_contracts.ProcessNode`; the incident builder (`incident.py`) converts. Nodes compare by identity and are
hashable.

* **Identity.** Keyed by `process_instance_id` only. PID is display/fallback (`live_by_pid`, `live_node_for_pid`).
* **Placeholders.** An unknown parent, or an event from a process whose start was never seen, creates a node with
  `placeholder=True`, `binary="<unknown>"` (or the event's binary), no invented parent, and no start time unless an
  event reports `process_start_time_utc`. A real start later upgrades it in place and keeps children, events and every
  field the start does not repeat. An adapter can seed a placeholder with `attributes.placeholder=true` or
  `attributes.identity_resolution="placeholder"` on a `process_start`.
* **Unresolved ancestry.** `ProcessNode.parent_unresolved` (`str | None`) keeps the first non-empty string that any
  applied event of the process carried in `attributes.parent_unresolved`: a start (also a repeated one that is not
  cached), a file, network or DNS event, or an exit. A later different reason, an event without one, a placeholder
  upgrade or a parent established later never changes or clears it. It is **history, not the current relationship**:
  it is separate from `parent_process_instance_id`, links nothing, creates no placeholder and leaves
  `identity_resolution` and `placeholder` alone. It is runtime-only (not in any contract) and holds no event id. It
  survives event-cache eviction, but not node removal (`gc`) or a restart. The exit of a process never seen, and a
  duplicate `event_id` still in the cache, record nothing. See
  [unresolved ancestry](#unresolved-ancestry-requirement-for-a4) for what A4 must do with it.
* **Exits and PID reuse.** `end_time_utc` comes only from an observed exit. If a newer start takes over a PID whose
  holder never exited, the old node gets `superseded_by` / `superseded_at_utc` and stays `end_time_utc=None`;
  an older start arriving late never takes the PID. `node.is_live` (false for exited and superseded) is required
  before acting on a process, and `node.dead_since` drives retention.
* **`is_live` is necessary, not sufficient (decision for the response gate, task A6, not implemented yet).** The
  graph only knows what the sensor reported: a placeholder's PID is a guess, an ambiguous placeholder is just
  un-indexed and keeps `is_live`, and an exit may not have been observed yet. Before terminating anything the
  gate must also verify against the OS, at action time, that the PID is still owned by the same process
  (executable path, plus start time where available). `ProcessNode.order` is a runtime-only arrival rank; it is
  never part of `HostEvent`, `Incident` or any schema.
* **Bounds.** Event cache `max_events` and per-node references `max_events_per_node` are strict and always agree
  (evicting an event removes the reference). Nodes: `gc()` removes dead nodes older than `retention_seconds` (kept
  while they still have retained children), then enforces `max_nodes` (dead leaves, dead parents, then oldest live).
  `gc()` runs by itself every `auto_gc_interval` applied events, so the graph exceeds `max_nodes` by at most
  `2 * auto_gc_interval` between runs. `auto_gc_interval=0` leaves gc to the caller (one warning if it is neglected).
  In the live agent pass `clock=lambda: datetime.now(timezone.utc)`; replay omits it and uses the newest event time.
* **Ordering.** `events_for` returns events by (timestamp, arrival order) and `descendants` orders siblings by
  (start time, order first seen). IDs are never tie-breakers: Tetragon exec ids and `new_event_id()` are random, so an
  ID sort would scramble events that share a millisecond.
* **Atomic rejection.** `apply` parses `timestamp_utc` and `process_start_time_utc` before touching anything; a
  malformed value raises `ValueError` and leaves the graph (nodes, cache, PID index, clocks) exactly as it was.
* **PID ownership.** A real start always takes a PID from a placeholder, whatever the placeholder's apparent age; a
  placeholder never takes a PID a real process holds. A seeded placeholder's synthetic start event is replaced by the
  authoritative one, so `events_for(..., ["process_start"])` returns the real start (subject to cache retention).
* **Time.** `parse_utc` / `format_utc` convert to and from `YYYY-MM-DDTHH:MM:SS.mmmZ`.

### Known limitations of the graph
Single-threaded; sensor event order is assumed (an exit before its start is ignored); the event cache is FIFO, not
LRU, and may evict an old start event of a long-lived process (the planned SQLite store, A5, is to keep full copies); a
forced eviction can leave a child pointing at a removed parent (`ancestors` stops there; the planned incident builder
must report `PARENT_NOT_OBSERVED`; if the same `process_instance_id` comes back, the parent regains its surviving
children); `apply` raises `ValueError` on a malformed timestamp, so the caller (the agent loop, A8) must handle it per
event; datetimes passed in must be timezone-aware.

## Rules loader (`nexus_endpoint_core.rules`, task A2)
Turns `contracts/rules/*.yaml` (format: `contracts/rules/RULE-FORMAT.md`) into immutable, validated rule objects with
regexes and CIDR networks compiled once. The loader never looks at events: evaluation is done by the
[rule engine](#rule-engine), so far for `single` and `sequence` rules.
```python
from nexus_endpoint_core import load_rules, load_rule, load_attack_mapping
rules = load_rules("contracts/rules")                   # RuleSet: .rules (sorted by id), .errors, .get(id), .for_os("linux")
rules = load_rules(path, strict=True)                   # raises RuleLoadError if any rule is rejected or none were found
rules = load_rules(path, attack_mapping="contracts/attack-mapping.yaml")   # explicit mapping: required
rule = load_rule("contracts/rules/NX-WIN-001.yaml")     # one file; raises RuleError listing every problem
rule = load_rule(path, attack_mapping=mapping_or_path)  # a path or an already loaded AttackMapping, as in load_rules
```
`Rule` fields mirror the YAML: `id, version, title, kind, os, severity, technique_ids, references, window_seconds,
ordered, context, steps, threshold, response, source`. A `Step` has `name, event_type, where, lineage`; `where` is a tuple
of `Predicate(field, op, operand, compiled)` (several operators on one field are separate predicates, all ANDed);
`Lineage(relation, of, max_depth, include_self)`; `ThresholdSpec(event_type, where, scope, distinct_field, group_by,
min_distinct, window_seconds)` with `scope = Scope(kind, depth)`; `ResponseSpec(action, target_step)`. All models are
frozen and every collection is a tuple. `ordered` is always a bool on a sequence (omitted means `True`) and `None` on
single and threshold rules, so an evaluator can never read an omitted value as "unordered". `RuleError`,
`RuleLoadError` and `AttackMappingError` can be copied and pickled.

**Policy.** A rejected rule is logged at ERROR (file name plus the path of every problem), listed in `RuleSet.errors`,
and the other rules still load; `strict=True` raises one `RuleLoadError` instead. A missing rules directory, and a
required-but-missing or malformed ATT&CK mapping, raise immediately in both modes (`FileNotFoundError`,
`AttackMappingError`). A file must be named `<id>.yaml`, so duplicate ids cannot load: a stray copy is rejected naming
the file it should be, and the correctly named original stays authoritative. Within one rule, field-level problems are
reported first and cross-field problems (lineage targets, kind consistency, response) once those are fixed.

**Resilience.** One file can never abort a load. Files are limited to 64 KiB, YAML nesting to 20 levels (checked on the
parser's non-recursive event stream before the recursive constructor runs), no anchors or aliases, one document;
regex compilation failures (`re.error`, `OverflowError`, `RecursionError`) reject the rule. As a last line of defence
`load_rules` turns any other `Exception` from one file into a `RuleError` with `unexpected=True` (the original is its
`__cause__`), logs it with its traceback and continues; `strict=True` raises `RuleLoadError`. `KeyboardInterrupt` and
`SystemExit` are never caught, and `load_rule` itself does not hide a defect.

**ATT&CK mapping.** An explicit `attack_mapping=` must exist and be well formed. Without one,
`<rules dir>/../attack-mapping.yaml` is used when it exists. When it does not exist the check is skipped for an
independent directory, but never for the repository layout `contracts/rules`, where a missing mapping raises
`AttackMappingError`. With a mapping, each rule's `technique_ids` must exist in it and equal its list for that rule id.

**What is validated** (decisions where `RULE-FORMAT.md` is silent; none changes a contract): unknown keys are errors; `context`
requires `max_descendant_depth` and `incident_window_seconds` (`max_ancestors` defaults to 3); `window_seconds` is required
for single/sequence and forbidden for threshold; `ordered` only on sequences (default true); a single rule has one step and
a sequence 2 to 5; every step needs a non-empty `where`; field paths are the `RULE-FORMAT.md` list plus `attributes.<key>`
and must suit the step's `event_type`; operators must suit the field (text operators on free text, CIDR on `network.dst_ip`,
`gte`/`lte` on ports; the text operators also work on `network.dst_ip`) and closed-set values (`file.operation`, `network.direction`, `network.protocol`) are checked against
the contract (a Windows-only rule may spell them in any case, since `equals` is case-insensitive there, and the stored value is
the canonical spelling; a rule that covers Linux must match exactly); CIDRs must have no host bits set; regexes are at most 500
characters and pass the screen below; lineage targets must be existing,
other steps (earlier ones in an ordered rule, no cycles otherwise) and `descendant_of` needs `max_depth` 1 to 10;
`response.target_step` must be a step, the rule's severity at least `high`, and thresholds cannot respond. YAML is read
with a safe loader that rejects duplicate keys, anchors/aliases, extra documents, deep nesting, files over 64 KiB and
non-UTF-8 text.

### Regex safety (read before adding a regex backend)
The `regex` operator is kept, but Python's `re` backtracks and has **no timeout**: `(a+)+$` needs seconds on 26 characters of
attacker-controlled text and doubles with each one. Loading applies a conservative lexical screen. It is a **heuristic, not a
guarantee** (it uses no private `re` internals): it refuses nested unbounded repetition (`(a+)+`, `(.*a)*`, `(\d+\.)+`),
repeated groups whose alternatives may overlap (`(a|ab)*`, `(a|b+)+`; `(foo|bar)+` is fine), repeat counts above 1000 or
nested counts multiplying above 10,000, verbose `(?x)` patterns and syntax it cannot analyse. Atomic groups `(?>...)` and
possessive quantifiers (Python 3.11+) are the escape hatch. It does **not** catch polynomial blow-ups such as `.*.*x`, it
refuses some harmless patterns, and it proves nothing about an accepted one. No shipped rule uses `regex`.

**Mandatory at evaluation time** (the loader cannot provide this): never run a rule regex on event text in the evaluation
path without a hard time bound; **input truncation alone is not sufficient**, since an exponential pattern is already slow
at about 30 characters. How to provide a real timeout is an architectural decision that has **not** been taken. Until it
is, the engine behaves as option (d) below.
* **(a) the third-party `regex` package** with `search(..., timeout=...)`: one new binary dependency, nearly source compatible;
* **(b) RE2** (`google-re2`): linear time by construction, new dependency, but no back-references or look-around, so some
  accepted patterns would have to be refused;
* **(c) a worker process** killed at a deadline: no dependency, but more machinery and latency; the only way to bound stdlib `re`;
* **(d) refuse to evaluate `regex` predicates** until one of the above is chosen.

### Known limitations and open questions (A2)
* **`scope: lineage(N)`** is parsed and its depth kept, but `RULE-FORMAT.md` does not define what it traverses
  (descendants only, or ancestors and descendants). Nothing interprets it: the engine **disables** a threshold rule
  with that scope at startup (`threshold_scope_unsupported`; strict mode refuses to start) until its semantics are
  agreed. No shipped rule uses it.
* Windows string normalization (case, slashes) is applied at match time (`predicates.py`), not here, because
  `NX-ANY-001` covers both OSes; operands are kept as authored (enum values canonicalized as described). Regexes are
  compiled without flags, but the engine never runs the compiled pattern: an approved backend would receive the pattern
  text and the raw event text (`RULE-FORMAT.md` defines `regex` as Python `re.search`).
* Five of the seven shipped rules have no sibling fixtures yet (`RULE-FORMAT.md` asks for them); they are still owed
  from task A3. Neither single rule has one.
* The ATT&CK check mirrors `tools/validate_fixtures.py` (exact ordered list equality).

## Rule engine
A3a and A3b phase 1. `engine.py` evaluates one `HostEvent` at a time against the loaded rules, using the process
graph; `predicates.py` tests a step's `where` against an event. (`docs/01-ARCHITECTURE.md` section 2.2 places evaluation in `rules.py`; it is
implemented in these two modules.) The engine returns **results**, not incidents: it builds no `Incident`, stores and
sends nothing, and performs **no response**. The docstring of `engine.py` is the detailed reference.

These names are importable from `nexus_endpoint_core`: `RuleEngine`, `EngineLimits`, `EngineStats`, `EngineResult`,
`EngineMatch`, `SuppressedMatch`, `DisabledRule`, `RuleEngineError`, `DEFAULT_ROOT_STOP_BINARIES`, `RegexBackend` and
`RegexTimeout`. The annotation types `Disposition` and `IndexEntry` come from `nexus_endpoint_core.engine`; the
predicate helpers stay in `nexus_endpoint_core.predicates`.

### Usage example
Run from the repository root. It builds events by hand; in an agent they would come from an adapter.
```python
from nexus_contracts import HostEvent
from nexus_endpoint_core import ProcessGraph, RuleEngine, load_rules

ENDPOINT = "windows-vm-01"


def start(number: int, name: str, binary: str, parent: str | None = None) -> HostEvent:
    return HostEvent(
        event_id=f"{ENDPOINT}:evt-{number:012x}", endpoint_id=ENDPOINT, os="windows", event_type="process_start",
        timestamp_utc=f"2026-11-15T10:00:{number:02d}.000Z", process_instance_id=f"{ENDPOINT}:{name}",
        parent_process_instance_id=f"{ENDPOINT}:{parent}" if parent else None, pid=1000 + number, binary=binary)


rules = load_rules("contracts/rules", strict=True)
graph = ProcessGraph()
engine = RuleEngine(rules, endpoint_id=ENDPOINT, strict=True)

events = [start(1, "shell", "C:\\Windows\\System32\\cmd.exe"),
          start(2, "first", "C:\\Lab\\bin\\lab-test.exe", parent="shell"),
          start(3, "second", "C:\\Lab\\bin\\lab-test.exe", parent="shell")]

for event in events:
    try:
        graph.apply(event)                      # 1. always first
    except ValueError:                          #    malformed timestamp: the graph is unchanged, so do not evaluate
        continue
    result = engine.evaluate(graph, event)      # 2. immediately afterwards, once per event
    print(result.disposition, len(result.matches), len(result.suppressed))
    for match in result.matches:
        print("  new:", match.rule.id, match.root_process_instance_id, match.to_contract().bindings)
    for repeat in result.suppressed:
        print("  repeat:", repeat.rule.id, repeat.trigger_event_id)
```
Output:
```text
evaluated 0 0
evaluated 1 0
  new: NX-WIN-002 windows-vm-01:shell {'bin': 'windows-vm-01:evt-000000000002'}
evaluated 0 1
  repeat: NX-WIN-002 windows-vm-01:evt-000000000003
```

### Construction
```python
RuleEngine(rules, *, limits=None, regex_backend=None, strict=False, clock=None, endpoint_id=None,
           root_stop_binaries=DEFAULT_ROOT_STOP_BINARIES)
```
| Argument | Meaning |
|---|---|
| `rules` | A `RuleSet`, or an iterable of validated `Rule` objects. Only a `RuleSet` carries the loader's rejected rules. |
| `limits` | An `EngineLimits`; the defaults when omitted. |
| `regex_backend` | An object with `search(pattern, text) -> bool` that declares `enforces_time_limit = True`. None exists today; the declaration is not proof, so a backend needs its own review. |
| `strict` | Refuse to start instead of running with reduced coverage (below). |
| `clock` | Live mode: returns a timezone-aware `datetime`. Omit for deterministic replay. |
| `endpoint_id` | The endpoint served (lowercase letters, digits, `-`). **A live deployment must pass it.** |
| `root_stop_binaries` | Bare file names that root selection never climbs into. Replaces the default list; `()` disables it. |

A wrong argument type raises `TypeError`; a bad `endpoint_id` or stop-list entry, or duplicate rule ids, raise
`ValueError`. `RuleEngineError` (a `ValueError`) covers the startup refusals below and carries `.disabled` and
`.load_errors`.

### Startup: `strict` and disabled rules
A rule is **disabled** when it cannot be evaluated safely: it uses `regex` and there is no approved backend
(`regex_backend_unavailable`), or its `min_distinct` exceeds `max_values_per_key` (`min_distinct_exceeds_limit`).

| Situation | `strict=False` | `strict=True` (intended for the live agent) |
|---|---|---|
| A disabled rule | listed in `engine.disabled_rules`, logged, not indexed | `RuleEngineError` |
| A rule the loader rejected (`RuleSet.errors`) | listed in `engine.load_errors`, logged | `RuleEngineError` |
| No enabled rule | warning; the engine detects nothing | `RuleEngineError` |
| Sequence rules need more candidate slots than `max_total_candidate_events` | `RuleEngineError` | `RuleEngineError` |

This is separate from `load_rules(..., strict=True)`, which refuses at load time.

### Calling contract
* **One engine and one graph per endpoint, used from a single thread.**
* Call `graph.apply(event)`, then `engine.evaluate(graph, event)` immediately, once per event and in the same order.
  If a later `apply` or `gc` removes the process first, the result is `not_in_graph`.
* Set enrichment such as `attributes.ti_hash_hit` on the event **before** `graph.apply`.
* The engine only reads the graph and the event.
* In live use pass `clock=lambda: datetime.now(timezone.utc)` to the engine and to the graph. The engine then ignores
  events more than `max_future_skew_seconds` ahead of the clock. Without a clock it reads no wall time.
* An engine serves one endpoint and one OS. Without `endpoint_id`, the first accepted event fixes the endpoint (tests
  and replay only); the first accepted event always fixes the OS. Every other endpoint or OS is rejected.

### How predicates match
A missing value never matches, for any operator (including `not_in_cidr`), and the binary `<unknown>` counts as
missing. Comparisons are typed (`True` is not `1`, `"80"` is not `80`). Windows string comparisons ignore case and treat
`\` as `/`; Linux comparisons are exact. `network.dst_ip` is compared as an address by `equals`, `in` and the CIDR
operators. `regex` goes only to the backend, on raw text: text over 4096 characters is not sent and a `RegexTimeout` is
no match, while any other backend exception propagates.

### Results
`evaluate` returns an `EngineResult(matches, suppressed, disposition)`. The checks run in the order below, and the first
one that applies decides the disposition. Each has its own `EngineStats` counter.

| `disposition` | Meaning | Counter |
|---|---|---|
| `bad_identity` | `process_instance_id` is not prefixed with the event's `endpoint_id` | `events_rejected_bad_identity` |
| `foreign` | another endpoint or OS | `events_rejected_foreign` |
| `future` | live mode only: too far ahead of the clock | `events_ignored_future` |
| `no_rules` | no enabled rule listens to this OS and event type, whether or not its process is in the graph | `events_ignored_no_rules` |
| `not_in_graph` | a rule listens to this event type, but its process is not in the graph (`apply` skipped, node removed, or a process never seen) | `events_ignored_not_in_graph` |
| `duplicate` | the event id is already remembered | `events_ignored_duplicate` |
| `evaluated` | passed every check ("accepted"), with or without a match | `events_evaluated` |

`evaluated` does not mean a rule matched: a sequence step's event is `evaluated` and stored as a candidate even when it
completes nothing, and a threshold event is counted even when the threshold is not reached. Matches
and suppressed repeats are tuples in rule-id order. Results are immutable.

**`EngineMatch`** is a new detection:
* what matched: `rule`, `bindings` (step name to event id, in rule-step order), `events` (step name to `HostEvent`),
  `trigger_event_id` (the event whose `evaluate` call completed it, always one of the bindings), `matched_at` (the
  latest bound event's time; for a single rule, the event's own), `process_by_step`;
* the root and facts for an incident builder: `root_process_instance_id`, `root_parent_is_placeholder`,
  `root_parent_missing`, `placeholder_process_ids` (placeholder bound processes, then placeholders on the lineage paths
  between them), `identity_inferred_event_ids` (bound events whose `identity_resolution` is not `"native"`). These do
  not cover [unresolved ancestry](#unresolved-ancestry-requirement-for-a4);
* `response_target_process_id`, set when the rule declares a response. It is **only a request: nothing is terminated**;
* `counted_process_id` and `distinct_count` are set for threshold rules only (see
  [Threshold rules](#threshold-rules-a3b-phase-2)), and `None` otherwise.

`to_contract()` returns a `nexus_contracts.RuleMatch` (`rule_id`, `rule_version`, `matched_at_utc`, `bindings`).

**`SuppressedMatch`** is a repeat of a detection: `rule`, `root_process_instance_id`, `matched_at`, `trigger_event_id`,
`bindings`, `events`, `match`. It is not a new rule match and has no `to_contract()`; the incident builder adds its
events to the incident that owns its suppression key as context ([Aggregation](#aggregation-a4b-b)).

A seeded placeholder `process_start` (see [Placeholders](#process-graph-nexus_endpoint_coregraph)) was not observed and
never matches. `placeholder_starts_skipped` counts the refused (rule, event) pairs, not processes.

### Root selection
From the matching process (for a sequence, the process of its **earliest** bound event, as `docs/02-CORRELATION.md`
section 4 counts `max_ancestors` from the earliest bound process), the engine follows observed parent links up to the
rule's `context.max_ancestors` generations. It stops before a parent that is missing, a placeholder, already visited, or named in the stop list
(`DEFAULT_ROOT_STOP_BINARIES`, for example `systemd`, `sshd`, `explorer.exe`, `svchost.exe`; compared by file name,
ignoring case). Nothing is invented: a missing or placeholder parent of the root is reported in the match. A parent
that the sensor reported as unresolved is **not** (next section). Root selection never decides whether a rule matches.

### Unresolved ancestry (requirement for A4)
**Process identity confidence and ancestry completeness are independent.** The Linux adapter can report an observed
process with a trustworthy identity (`attributes.identity_resolution="native"`) whose ancestry it could not resolve:
`attributes.parent_unresolved` is `"sensor_task_walk"` or `"conflicting_sensor_parent"`, and the event has no
`parent_process_instance_id`. Such a `process_start` matches like any other. Unless an earlier event already gave the
process a parent, it is its own root, `identity_inferred_event_ids` and `placeholder_process_ids` stay empty, and both
`root_parent_missing` and `root_parent_is_placeholder` are `False`.

**`root_parent_missing=False` does not prove that the ancestry is complete.** The flag is `True` only when the root
records a parent id whose node is not in the graph. With no parent id it is `False`, whatever the sensor said about why.

The graph keeps the first reason of each process on its node, `ProcessNode.parent_unresolved` (see
[Process graph](#process-graph-nexus_endpoint_coregraph)), so it outlives the event that carried it. The engine's
results do not report it. The incident builder **MUST** (A4a does this for fresh matches; the table's last row is an
`OTHER` gap):
1. read `graph.get(process_id).parent_unresolved` for every process on the path from the matching one up to the root,
   right after `evaluate` and before the next `apply` or `gc`. Bound events are not enough: when a child matches and
   the root is an unresolved ancestor, no event in the match carries the reason;
2. also inspect the attributes of every bound `HostEvent`, in `EngineMatch.events` and `SuppressedMatch.events`. The
   node keeps only the first reason, and these events are evidence A4 actually holds;
3. read the field as **historical sensor uncertainty**. For each process that has a reason, judge the current
   relationship separately, from the node's `parent_process_instance_id` and the parent node:

   | The process's current parent | What A4 reports |
   |---|---|
   | no `parent_process_instance_id` | the parent is currently missing: an evidence gap (the contract's `PARENT_NOT_OBSERVED` code fits), with the reason in its message |
   | a parent id whose node is gone, or is a placeholder | the parent is still not observed: the same gap |
   | a parent node that is present and not a placeholder | the relationship was established and stands on its own evidence. Do not report that parent as missing; keep the reason as a historical note (the `OTHER` code fits). If no included process start names that parent, the link is `inferred` and a separate gap says it rests on a non-start event (see "What it builds") |

   The field does not say whether the reason was reported before or after the parent link;
4. never add or remove a parent relationship because of the reason, or treat the process identity as inferred because
   of it;
5. not invent an `evidence_event_id`. The node records no event id, and the original event may have been evicted. Cite
   an event only if A4 holds the `HostEvent` that carries the reason (bound, or still cached); otherwise report the
   reason without one. A retained reason is diagnostic metadata, not durable source evidence.

**No reason is not proof of completeness.** It only means that none was found: the metadata lives in memory, so
removing a node (`gc`, `max_nodes`) or restarting loses it until persistence (A5) is implemented. A node created
again under the same id starts without it.

### Deduplication (best effort, bounded)
* The engine remembers the ids of the last `max_seen_events` evaluated events, matching or not. Skipped events are not
  remembered.
* Only the id is compared: the first evaluated arrival wins, and a redelivery does not renew its place (first in, first
  out). Earlier checks still apply, so a redelivery can also be reported as, for example, `not_in_graph`.
* It is **not exactly-once processing**. After an id leaves the horizon (`seen_evicted`) or the engine restarts, a
  redelivery is evaluated again and, depending on suppression state and the root, may be reported again.

### Suppression (bounded, in memory)
* Keyed by `(rule_id, root_process_instance_id)`, judged by **event timestamps** in whole milliseconds, using the
  rule's `context.incident_window_seconds`.
* While the key's entry is retained, a repeat stamped before its expiry is a `SuppressedMatch`; one at or after it is a
  new `EngineMatch`.
* The window **slides**: a repeat inside it moves the expiry to the latest hit plus the window. While the entry is
  retained, matching activity that continues without a gap of a whole window therefore keeps it active, with no new
  `EngineMatch` for that key. An older, late event is suppressed too and never moves the window back.
* This is suppression state only. A3a has **no incident lifecycle** (A4): the window does not open, extend or close an
  incident. (`docs/02-CORRELATION.md` section 3 words this as firing once per `incident_window_seconds`; the engine does
  not fire again merely because that long has passed since the first hit.)
* Expired entries are not swept. They stay until the same key replaces them or the `max_suppression_entries` cap removes
  one: an entry expired at the new event's time if there is one (`suppression_expired`, also counted on replacement),
  otherwise the least recently updated (`suppression_evicted`: that detection may fire again). Both counters are
  relative to the triggering event's time, so out-of-order or future-dated events can make either label misleading.
* The state is **not durable**: after a restart, a repeat that would have been suppressed is reported as new.

### Sequence rules (A3b phase 1)
A `kind: sequence` rule detects when every step is bound to its own accepted event and all constraints hold. The
`engine.py` docstring ("Sequence rules") is the detailed reference.

* **Candidates.** Each accepted event that satisfies a step's `where` is stored as a candidate for that step, with its
  timestamp and arrival rank. Seeded placeholder starts are never candidates. A step store deduplicates event ids
  itself (the first arrival wins), so a redelivery after the [dedup horizon](#deduplication-best-effort-bounded) adds
  nothing. Nothing is removed because time passed: only the per-step cap removes candidates.
* **Anchors.** An event that satisfies a step is also an anchor at that step, **whichever step it is**. A sequence
  completed by a late, out-of-order event is therefore found, and the trigger is that late event.
* **Constraints of a binding:**
  * one event per step: an event never fills two steps of one binding;
  * the window: the earliest and latest bound timestamps are at most `window_seconds` apart, **inclusive**;
  * `ordered: true`: steps follow the listed order by (timestamp, arrival rank). Equal timestamps are ordered by the
    order in which `evaluate` accepted them, never by event id. `ordered: false` drops this constraint;
  * lineage on the graph as it is when the anchor arrives: `same` (the same `process_instance_id`), `child_of` (one
    observed parent link), `descendant_of` (up to `max_depth` links; `include_self` also accepts the same process).
    Links pass through placeholders but never across a missing node, and PIDs are never used;
  * every bound process is still in the graph.
* **One detection per distinct root.** The search enumerates the complete bindings of every anchor position (in
  step order) and computes each binding's root. The first binding found for a root is that root's **preferred**
  binding; later, equivalent bindings of the same root are dropped. Each distinct `(rule, root)` is reported once,
  with its own bindings, evidence, `process_by_step`, placeholder and inferred-identity facts, `matched_at` and
  response target. Evidence of different roots is never combined. Example (`test_engine_sequence.py`): under nested
  interpreters `py1 -> py2 -> bash`, one connection gives two matches, `interp = py2` (root `c`) and `interp = py1`
  (root `b`). Within a rule, results are in discovery order.
* **Preference, deterministic.** A depth-first search in step order; per step, the candidate nearest to the
  triggering event's time is tried first, then the latest arrival. In an ordered rule the earliest bound event is
  step 0's, so the step-0 candidate fixes the root: a candidate whose root is already found is skipped, and once a
  binding completes the search moves to the next step-0 candidate. An unordered rule has no such shortcut and spends
  budget on equivalent bindings.
* **`matched_at` and the trigger.** `matched_at` is the latest bound **event time** (logical completion of the
  sequence); `trigger_event_id` is the event whose `evaluate` call completed it, which is a late, earlier-stamped
  event when delivery is out of order. Order and windows use event time; arrival order only breaks timestamp ties.
* **Suppression per root.** Each root found by one evaluation is registered once, independently. One event can be a
  new `EngineMatch` for one root and a `SuppressedMatch` for another, and a repeat of root A never suppresses root B.
* **After a match.** Candidates are not consumed. Another completion for the same `(rule, root)` inside the incident
  window is a `SuppressedMatch` with its own complete binding, ready to be added to the incident as evidence (A4).
  Suppression is timed by `matched_at`.

**Coverage is complete only when the search is exhaustive.** Each way a sequence can be lost is counted. A plain miss
(a step that never happened) is not counted:

| Counter | When |
|---|---|
| `sequence_candidates_expired` | a candidate removed at `max_candidates_per_step` that was outside the rule window of the event that caused the removal. Under out-of-order delivery a later event could still have needed it, so this is a weaker loss signal, not proof of harmlessness |
| `sequence_candidates_evicted` | a candidate removed at the cap while still inside the window (rate-limited warning): a detection may be missed |
| `sequence_searches_truncated` | a (rule, event) search did not try candidates beyond `max_search_candidates` |
| `sequence_searches_exhausted` | a (rule, event) search ran out of its shared `max_search_nodes` budget before it ended (rate-limited warning) |
| `sequence_candidates_unavailable` | a (rule, event) search skipped in-window candidates whose process left the graph |

The three search counters are counted **once per (rule, event)**, whatever the number of anchor positions, and
**also when roots were found**: the roots already found are reported, and another root may have been missed. A search
that ends exactly at its budget is complete and not counted. An anchor position where some step has no candidate at
all cannot bind, so limits on its other steps are not counted.

The cap removes the **oldest** candidate by (timestamp, arrival), which can be the new one itself if it is the oldest.
That favours recent activity, and a burst of matching events can push out an older candidate that a later event still
needed: that is what `sequence_candidates_evicted` counts. The expired and evicted labels are judged at one event's time,
so out-of-order streams can make them misleading, as for the suppression counters.

### Threshold rules (A3b phase 2)
A `kind: threshold` rule detects when one process reaches `min_distinct` distinct values of `distinct_field` within
`window_seconds` (inclusive) of event time, per `group_by` value. The shipped `NX-LIN-002` and `NX-WIN-003` count 15
distinct destination ports to one destination IP within 10 s. The `engine.py` docstring ("Threshold rules") is the
detailed reference.

* **Counting key.** `(rule, process_instance_id, group)`. Only `scope: process` is supported; two processes that
  reuse a PID are counted apart. Values compare like `equals`: IP fields as addresses, Windows strings case-folded,
  Linux strings exactly, `1` and `1.0` as one number, booleans apart from numbers. Missing values are not counted;
  present but uncomparable ones (containers, NaN, unparsable addresses) are counted in `threshold_values_unusable`.
* **Witnesses.** Each value keeps a short, time-sorted list of real events. A middle event whose two neighbours are at
  most one window apart is dropped ("thinning"); that never changes which windows contain the value, whatever the
  arrival order. The first and latest event of a value always stay.
* **Detection.** Every event is checked against all windows that contain it, so a late event that completes a past
  window is found. Among windows with the same count the latest is reported.
* **Evidence.** One witness per counted value (its latest retained event inside the window) plus the triggering event,
  always bound even when it is an older repeat, in event-time order, named `hit_001`, `hit_002`, ... All bound
  events are real, belong to one counting key and lie within one window. `distinct_count` is the window's count, and
  `counted_process_id` the counting process. The root is selected from that process as for single rules, and only
  reported. Above `max_threshold_bindings` the trigger and the most recent witnesses are kept
  (`threshold_bindings_truncated`); startup requires `min_distinct + 1 <= max_threshold_bindings`, so truncated
  evidence still proves the threshold.
* **Suppression per `(rule, counting process)`**, as `RULE-FORMAT.md` states: a second destination IP of the same
  process is a `SuppressedMatch` with its own evidence; a sibling process under the same root is a separate detection.
  The window slides like the other kinds.
* **Time.** The watermark is the newest accepted event time (live: the earlier of that and the clock). Completeness is
  guaranteed for events within `threshold_lateness_seconds` (L, default 2) of the watermark. Older events
  (`threshold_events_late`) and, live, future-dated ones (`threshold_events_ahead`) are still evaluated, best effort.
* **Capacity.** Needed witnesses lie within `2L + W` of each other, which a thinned list fills with at most
  `2 * ceil((2L + W) / W) + 1` events (5 for W = 10 s, L = 2 s). A rule that needs more than `max_witnesses_per_value`
  is disabled at startup (`threshold_witness_capacity`).

**Coverage is complete within the assumption.** If every event is within L of the watermark and no `*_evicted`
counter moved, no threshold detection is lost (checked against a brute-force oracle on random streams in
`test_engine_threshold.py`). Each other case is counted:

| Counter | When |
|---|---|
| `threshold_events_late` / `threshold_events_ahead` | an event outside the lateness assumption (evaluated best effort) |
| `threshold_witnesses_expired` / `_evicted` | the oldest witness of a value removed at `max_witnesses_per_value`; expired when older than watermark − L − W |
| `threshold_values_expired` / `_evicted` | a new value at `max_values_per_key` removed the value whose latest witness was oldest |
| `threshold_keys_expired` / `_evicted` | a new key at `max_threshold_keys` removed a dead key if any, else the least recently updated |
| `threshold_values_unusable` | a distinct or group value that is present but cannot be compared |
| `threshold_bindings_truncated` | evidence cut at `max_threshold_bindings` (still proves the threshold) |

`*_evicted` counters log a rate-limited warning: a detection may be missed. `*_expired` ones cannot affect any event
within the assumption.

**Default limits: 256 keys × 32 values × 5 witnesses** (at most 40,960 witnesses). They were chosen from synthetic
measurements on one development machine (Windows, Python 3.13, events shaped like the Linux adapter's), **not
production numbers**. "Full table" is a deliberate worst case: every key at every limit. Memory is the threshold
state alone (tracemalloc, measured by releasing it); the working set is the whole test process's peak.

| Keys × values × witnesses | Full table: state / process working set | Worst pause filling it (all gen-2 GC) | Fast sweep, mean per event | Busy host (20 new process/address pairs per s) | Slow scan (2 ports/s) lost above |
|---|---|---|---|---|---|
| 1,024 × 128 × 5 (old default) | ≈ 1.75 GiB / 1,856 MiB | 5,087 ms (13 gen-2 runs, 34 s in total) | 320 µs | no live key evicted | ≈ 2,050 new keys/s |
| 512 × 32 × 5 | 207 MiB / 290 MiB | 288 ms | 124 µs | no live key evicted | ≈ 1,020 new keys/s |
| **256 × 32 × 5 (default)** | **102 MiB / 165 MiB** | **110 ms** | **125 µs** | **no live key evicted** | **≈ 510 new keys/s** |
| 128 × 32 × 5 | 50 MiB / 101 MiB | 6 ms (no gen-2 run) | 123 µs | **2,117 live keys evicted** | ≈ 255 new keys/s |

* **Memory** is about 2.6 KiB per witness at 32 values (2.9 KiB at 128), almost all of it the retained `HostEvent`, so
  the bound scales with `max_threshold_keys * max_values_per_key * max_witnesses_per_value`. `state_bounds()` reports
  that product, and a deliberate fill reaches it exactly.
* **`max_witnesses_per_value` = 5** is not a tuning knob: it is the smallest value that keeps the completeness
  guarantee for 10 s windows and L = 2 s (a smaller one disables the shipped rules).
* **`max_values_per_key` = 32.** The shipped rules need 15. A `threshold_values_evicted` removal is in general a
  **possible loss of detection coverage**. It costs only repeat evidence and `distinct_count` fidelity (a sweep reports
  at most 32), never a first detection, when **all** of these hold (proof in the `engine.py` docstring):
  1. every event was within `threshold_lateness_seconds` (L) of the watermark: `threshold_events_late` and
     `threshold_events_ahead` are 0;
  2. in live mode, the clock never goes back;
  3. `max_values_per_key >= k * (min_distinct - 1) + 1`, with `k = ceil((W + 2L) / W)`: 29 for the shipped rules;
  4. `incident_window_seconds >= 2 * (W + L)` (24 s; the shipped rules use 120 s), and the process's suppression entry
     was not removed (`suppression_evicted`).

  Under 1 to 3 the eviction happens only while the key already has a reported window at the threshold, and any
  detection it costs ends within 2 × (W + L) of that report; 4 makes that detection a repeat. The claim is checked
  against an all-events oracle on random replay and live streams (repeats, disorder, future-dated events, two groups).
  A test also shows a first detection lost, and counted, with `max_values_per_key` equal to `min_distinct`. A
  full-port sweep is detected at its 15th port with every configuration; 128 values only made each event about 2.5
  times slower.
* **`max_threshold_keys` = 256** must exceed the number of distinct `(process, destination)` pairs active within
  W + L = 12 s, about 21 new pairs per second sustained. The busy-host scenario (30 processes, 60 addresses, 20
  connections/s, all shipped rules loaded) stays under it at 256 and overflows at 128. Past the cap, the least recently
  updated key is removed (`threshold_keys_evicted`, with a warning). A scanner refreshes its key on every probe, so an
  attacker must open about `max_threshold_keys` × probe-rate new pairs per second to flush it. That is 510/s against
  a scan of 2 ports/s, and far more against nmap-speed scans. Each such loss is counted.
* **Evidence cap.** A detection binds at most one witness per value plus the trigger: at most 33 events with the
  defaults, well under `max_threshold_bindings` (200, the contract's `Incident.evidence` cap). So with the defaults
  `threshold_bindings_truncated` stays 0; it can move only when `max_threshold_bindings` is set lower.
* **These figures are threshold state only, not agent memory.** The graph (up to 100,000 cached events and 50,000
  nodes by default), sequence candidates (up to 50,000 events), suppression entries, the deduplication horizon, the
  adapter, transport and the interpreter all add to it, and an event can be held by several of them at once. **The
  graph, sequence, threshold and other agent memory must be measured together during A8 integration**, on the 2 GB
  lab VMs, before any of these defaults is called safe for the whole agent.
* **Latency.** Mean cost was 35 to 125 µs per event in every scenario at these limits. Eviction work stayed under 4 ms
  per event even during key floods (measured with the garbage collector off). Every larger pause was a gen-2 garbage
  collection, whose length grows with all live objects in the process, the graph's event cache included (about 64 ms
  with 40,000 cached events and no threshold state).

### Limits (`EngineLimits`)
Counts of items, not bytes. Invalid or mutually inconsistent values raise `ValueError`.

| Field | Default | Effect |
|---|---|---|
| `max_seen_events` | 50000 | deduplication horizon |
| `max_suppression_entries` | 4096 | suppression cap |
| `max_future_skew_seconds` | 300 | live mode future check |
| `max_candidates_per_step` | 128 | sequence candidates kept per rule step |
| `max_total_candidate_events` | 50000 | startup capacity check: the per-step caps of all sequence steps must fit in it |
| `max_search_candidates` | 64 | candidates tried per step and anchor position |
| `max_search_nodes` | 2000 | candidates examined per (rule, event), shared by all its anchor positions, before the search stops |
| `max_values_per_key` | 32 | distinct values kept per threshold key; disables threshold rules whose `min_distinct` is larger (keep it at least `2 * min_distinct - 1`) |
| `max_threshold_keys` | 256 | threshold keys `(rule, process, group)` kept; raise it if `threshold_keys_evicted` moves under normal load |
| `max_threshold_bindings` | 200 | evidence events per threshold detection; must be at least `min_distinct + 1` |
| `threshold_lateness_seconds` | 2 | provisional: how far from the watermark an event may be and still be guaranteed |
| `max_witnesses_per_value` | 5 | provisional: witness events kept per value; must cover the rule's window and the lateness |

`max_threshold_keys * max_values_per_key * max_witnesses_per_value` may not exceed 25,000,000.

The work per accepted event is bounded: for each sequence rule it listens to, the search reads each other step's store
once per anchor position (at most `max_candidates_per_step` entries), sorts at most that many, and examines at most
`max_search_nodes` candidates for the whole (rule, event). The distinct roots it returns are therefore bounded too,
because every complete binding costs at least one examined candidate. A full store also scans its entries once to
choose what to remove. Enumerating all roots costs more than stopping at the first binding: a search that finds a
root keeps going until it is exhaustive or the budget runs out.

### Statistics and state
* `engine.stats()` returns an `EngineStats` snapshot: the counters above plus `events_received`, `seen_evicted`,
  `matches_emitted`, `matches_suppressed`, `placeholder_starts_skipped`, `suppression_expired`,
  `suppression_evicted`, the five sequence counters, the ten threshold counters, `rules_enabled`, `rules_disabled` and
  `rules_rejected_at_load`.
* `engine.state_bounds()` gives upper bounds in item counts (`seen_event_ids`, `suppression_entries`,
  `candidate_events`, `threshold_keys`, `threshold_value_records`, `threshold_witnesses`).
* `engine.state_sizes()` gives what is retained now (`seen_events`, `suppression_entries`, `candidate_events`,
  `threshold_keys`, `threshold_value_records`, `threshold_witnesses`), including expired entries and old candidates.
  One event counts once per step it satisfies.
* Also: `enabled_rules`, `disabled_rules`, `load_errors`, `endpoint_id`, `arrival_count` and
  `index_for(os_name, event_type)`, which lists listening steps, threshold rules included.

### Errors
An exception raised while an event is being prepared (for example by a regex backend) propagates and leaves suppression
state, sequence candidates, threshold state, detection counters and the seen record unchanged (`events_received` still counts the call), so the event can be
retried. A logging handler or filter that raises an ordinary exception during `evaluate` is ignored. `MemoryError`,
`KeyboardInterrupt` and `SystemExit` are not suppressed and updates are not transactional: one raised after the commit
began loses that call's results, and a retry may not recover them. Recovery is left to the agent loop (A8).

### Known limitations of the engine
* No regex backend, and no `scope: lineage(N)` threshold (disabled at startup).
* Threshold detection is complete only within `threshold_lateness_seconds` of the watermark and while no `*_evicted`
  counter moves, and state is in memory only ([Threshold rules](#threshold-rules-a3b-phase-2)). All threshold
  defaults (and `threshold_lateness_seconds` above all) are provisional until measured on lab sensors.
* **Garbage-collector pauses.** A worst-case full threshold table (default limits) caused gen-2 collections of about
  110 ms on the development machine. The pause grows with every live object in the agent (the graph's event cache
  included), not only threshold state. The engine does not tune the interpreter's collector; whether the agent (A8)
  should (for example `gc.freeze()` after startup) is open.
* Under a key flood (about `max_threshold_keys` new process/address pairs per scan probe), a slow scan can be lost.
  The loss is counted in `threshold_keys_evicted` and logged, but the detection is not recovered.
* Sequence detection is bounded, and in-memory only: candidate state does not survive a restart, a full step store
  drops its oldest candidate, and a search tries a limited number of candidates. Each such loss is counted (see
  [Sequence rules](#sequence-rules-a3b-phase-1)), but the detection is not recovered.
* **Distinct roots are complete only within the search limits.** Every distinct root is reported when the search is
  exhaustive. When `max_search_nodes`, `max_search_candidates`, a full candidate store or a process gone from the graph
  stops it, the roots found are reported and the loss is counted, but further roots are not recovered.
* Unordered rules spend search budget on equivalent same-root bindings (only ordered rules can skip them), so they
  reach `max_search_nodes` sooner under heavy matching load.
* A sequence's lineage is judged on the graph when the anchor arrives. A parent link that only appears later is not
  revisited for candidates already passed over, and a bound process must still be in the graph.
* The root of a sequence is an ancestor of its earliest bound process only. In an unordered rule this need not be an
  ancestor of every bound process.
* The sequence engine has been tested with synthetic events and the two repository fixtures, not with a live sensor.
* Single-threaded.
* Deduplication and suppression are bounded, in-memory and best effort; neither survives a restart.
* The engine itself persists, sends and responds to nothing; incidents come only from fresh matches (A4a).
* No result field reports `parent_unresolved`; it is read from the graph node, which holds only the first reason, no
  event id, and loses it when the node is removed or on restart
  ([unresolved ancestry](#unresolved-ancestry-requirement-for-a4)).
* A tiny `incident_window_seconds` is accepted but rounded to whole milliseconds: 0.0005 s or less becomes 0 ms, and
  repeats stamped at or after the latest hit are then reported as new matches. The shipped rules use 60 and 120 s.

## Incident builder (A4a)
`incident.py` turns `EngineMatch`es into contract-valid `Incident`s and publishes them through frozen, acknowledged
versions; since A4b-B it also aggregates (see [Aggregation](#aggregation-a4b-b)). **It must not be wired into a live
agent before A5** (no durable store behind `ack()`): it is deliberately not exported from the package. The module
docstring is the detailed reference.

```python
from nexus_endpoint_core.incident import IncidentBuilder, IncidentLimits

builder = IncidentBuilder(engine, os="linux", limits=IncidentLimits(), id_factory=None, clock=None,
                          agent_version="0.1.0", strict=True)
graph.apply(event)
result = engine.evaluate(graph, event)
builder.process(graph, event, result)          # immediately after evaluate, before the next apply or gc
for pending in builder.flush():                # PendingVersion(incident_id, version, status, fingerprint, document)
    store.commit(pending.document)             # A5 (not implemented): a DURABLE write of exactly these bytes
    builder.ack(pending)                       # only after the durable write succeeded
```
The engine must have been built with `endpoint_id=`. `clock` is for live use (as for the engine and graph); without
it nothing reads the wall clock. `id_factory(detected_at) -> str` makes ids deterministic for tests and replay; the
default is `<endpoint>:INC-<detected yyyymmddThhmmss>-<16 random hex>` (64 random bits, redrawn if in use).

**Incident ids are never reused within the builder's horizon.** A new id is refused while its incident is retained or
is among the last `IncidentLimits.remembered_ids` (4096) released ids: an injected factory that returns one makes
`process()` raise `IncidentBuilderError` with nothing changed. The horizon is bounded on purpose, so beyond it an
injected factory alone must guarantee that it never repeats an id. Uniqueness across restarts needs the durable store
(A5); until then it rests on the default ids' 64 random bits.

### What it builds
* **Process set:** the root, every bound process, the parent chain from each bound process up to a process already in
  the set (placeholders on it included), then descendants of bound processes up to `context.max_descendant_depth`
  started within the context window (the rule's window around the earliest and latest bound event). The root's own
  parent is never added; its id stays in `parent_process_instance_id`.
* **Evidence:** every bound event (`matched`), then start/exit events of the root and bound processes, then those of
  the other included processes, then their file, network and DNS events inside the context window (`context`),
  ordered by (timestamp, arrival). Seeded placeholder starts are never evidence.
* **Relationships:** `PARENT_OF` between included processes, `ACCESSED_FILE`, `CONNECTED_TO` (outbound only, until
  open question O1 is settled) and `RESOLVED`. Every edge cites at least one included event (`docs/07` §2.8).
  A `PARENT_OF` edge needs an included event of the child that names that parent, and cites the strongest one: the
  child's process start, else the earliest natively identified event, else the earliest one. It is `observed` only
  when all of these hold, otherwise `inferred` with a note:
  * the cited event is the child's process start (`docs/02` §2) and identified the child natively;
  * neither the child nor the parent is a placeholder, and the parent's own identity is native;
  * no included event of the child names another parent, or a positive parent PID other than the parent node's PID.

  A link resting on a non-start event (the start is not included, or names no parent) or disputed by another event
  also gets a `PARENT_NOT_OBSERVED` gap with `related: [parent, child, ...]`. A dispute is a **definitive
  contradiction** only when a natively identified event of a child the graph saw starting names another parent instance
  or a different positive parent PID. An event whose identity attribution is uncertain (`pid_start_time`, `unknown`,
  any non-native resolution), or any event of a placeholder child, is disclosed (note and gap, nothing dropped) but
  disproves nothing: the link stays `inferred` and the incident is `medium` through the identity cap. Missing `identity_resolution` metadata
  counts as native only for a process the graph saw starting, so `ACCESSED_FILE`, `CONNECTED_TO` and `RESOLVED` edges of
  a placeholder process are `inferred` too.
  A parent link that no included event names (known only to the process graph: the naming event left the cache or the
  incident, or was a seeded start, which is never evidence) is **omitted** and reported as `PARENT_NOT_OBSERVED` with
  `related: [parent, child]`.
  **Integration concern:** a non-start event that names the parent supports only an `inferred` link, but an adapter
  that fills `parent_process_instance_id` from its own tables on events whose sensor record carries no parent (Sysmon
  events other than EID 1) would still make that link look sensor-stated. Adapters must leave it unset when the sensor
  did not report it.
* **Connections:** one per included `network_connect` event, `connection_id = "conn-" + sha256(event_id)[:20]`, so it
  is stable across versions and unique. A connection whose addresses do not parse is omitted with an `OTHER` gap (the
  server would otherwise fail to store it).
* **Metadata:** `title` is the rule title; `severity` and `technique_ids` come from the rule only; `detected_at_utc`
  is the match time (the latest bound event); `updated_at_utc` never decreases.
* **Gaps:** `PARENT_NOT_OBSERVED` (a root with no parent identity or with a placeholder or missing parent, a missing
  or placeholder parent on the path, [unresolved ancestry](#unresolved-ancestry-requirement-for-a4), an omitted
  `PARENT_OF` link), `IDENTITY_INFERRED` (non-native identities, placeholder processes, and a process whose start the
  graph saw with a non-native identity when that start event is not included; the stored value also makes its parent and
  activity edges `inferred`), `FILE_READ_NOT_OBSERVABLE_ON_WINDOWS` (Windows, only when file evidence is included),
  `EVIDENCE_TRUNCATED`, `PROCESS_SET_TRUNCATED`, and `OTHER` for historical ancestry notes and omitted connections.
* **Confidence** (agreed with the M7 owner; decided in this order):

  | Level | Condition |
  |---|---|
  | `low` | A lineage the rule **requires** cannot be established from the published `PARENT_OF` relationships. This covers a sequence step with `child_of` or `descendant_of`: following published links upward from the bound process of the step does not reach the process of its `of` step within the allowed generations, because a link is **omitted** (no included event names the parent) or **definitively contradicted** (a natively identified event of the child names another parent or a different positive parent PID; an uncertain attribution does not count). |
  | `medium` | Any placeholder process or non-native identity **anywhere** in the incident (`docs/07` §2.8), or an omitted, disputed, placeholder or non-start-supported parent link on the matched path (the root, the bound processes and the chains between them). |
  | `high` | Otherwise. The root's own unobserved parent (placeholder, missing node, or no parent identity) needs its gap but does not lower confidence by itself. |

  * An inferred but evidence-backed link does **not** break a required lineage (that is `medium`). `same` lineages,
    single rules and threshold rules never give `low`. The check uses only the published incident and the rule
    definition, so M7 can repeat it without the graph. The engine verified the lineage on its graph: `low` marks a
    valid detection the incident cannot prove, not an invalid one.
  * Threshold witness truncation reports `EVIDENCE_TRUNCATED` and does not lower confidence: the engine keeps at least
    `min_distinct` witnesses. A match that binds fewer cannot prove its threshold and is refused as unrepresentable.
  * Truncation can indirectly lower confidence: dropping the event that supported a link on the matched path leaves it
    omitted or `inferred`, and `low` if the rule requires it.
  * **Agreed (M7 owner):** identity uncertainty in a `same` lineage or a threshold's counting process stays `medium`
    while the required condition is still verifiable (the equality of the bound process ids, `min_distinct` witnesses).
    It weakens attribution; it does not prevent verification. `low` is for a required condition that cannot be
    established. A parent disagreement from an event with an uncertain identity attribution is `medium` too.
  * **Not agreed yet (B3):** whether M7 accepts a non-native (fallback) non-start event naming the parent as support for
    an `inferred` link. A4a cites such an event with the identity and ancestry gaps; this follows the agreed principle
    but waits for the M7 owner's confirmation.
  * **Parent PID:** only a positive `ppid` observes anything. 0 means unknown (the graph's own marker; nothing in the
    adapters or contracts says a sensor's 0 means "no parent") and a negative value is not a PID: neither contradicts a
    parent. A conflicting parent instance id, or a different positive PID, from a natively identified event does.
* **`local_response`:** `{action: none, status: not_requested}`, or, for a rule that requests a response,
  `{action: terminate_process, status: not_requested, target_process_instance_id, detail}` where `detail` says nothing
  was submitted or executed. A4a never reports `dry_run`, `executed`, `denied` or `failed`.

### Limits and failure behaviour
* At most 50 process nodes and 200 evidence events (the contract). The root, the bound processes and every bound event
  are never dropped; the rest is kept in the order above, and the excess is reported as a gap with its count.
* **Threshold witnesses.** The engine binds one witness per value counted in the reported window plus the trigger
  (which can be a second event of an already witnessed value). Without truncation the bound events therefore cover
  exactly `distinct_count` values, compared with the engine's own canonicalization (IP fields as addresses, Windows
  strings case-folded). When they cover fewer, `max_threshold_bindings` cut witnesses of counted values, and the
  incident gets `EVIDENCE_TRUNCATED` ("N of the M counted values ... have no witness"), counted in
  `threshold_values_unwitnessed`. Reaching the cap exactly is not reported. A4a **cannot** see a cut that only removed a
  redundant second witness (every counted value still has one), nor anything the engine lost before counting (evicted
  values, witnesses or keys, late events): those appear only in `EngineStats`. With the default limits a fresh match
  binds 15 events and a repeat at most 33, so a cut needs a non-default cap and a lost suppression entry.
* **Unrepresentable matches** (a binding without its event, a bound process missing from the graph, more bound events
  or root and bound processes than the contract allows, a threshold witness without a countable value) are never
  published partially: strict mode raises `IncidentBuilderError`, non-strict mode counts `matches_unrepresentable` and
  logs an error. A body that fails validation (Pydantic or JSON Schema), whether a sub-model during preparation or the
  whole document, is a builder defect and always raises `IncidentBuilderError`, with the original error as its cause.
  Other errors (for example `attributes` values that cannot be serialized) propagate as they are. Construction checks
  that every enabled rule's smallest faithful incident fits.
* `IncidentLimits.max_incidents` (64) bounds the retained incidents, open or waiting for their closed version to be
  acknowledged. A detection that does not fit raises `IncidentBuilderError` in strict mode, and nothing from that call
  is committed. Non-strict mode keeps what fits, drops the rest, counts `matches_dropped_capacity` and logs an error.
  There is no forced closing in A4a.
* **Serialization-safe admission.** Before an incident is admitted, `process()` runs the publication path on it
  (Pydantic, JSON Schema, canonical UTF-8 JSON) and checks that every evidence event, read back from that JSON, equals
  the observed `HostEvent`. It refuses, and never repairs, an incident that:
  * cannot be encoded: a lone surrogate such as `"\udcff"` anywhere in the document, including identifiers and
    `attributes` keys. `HostEvent.model_validate` accepts such strings (`model_validate_json` does not), and the Linux
    adapter passes such a JSON escape through (checked on Windows with its POSIX calls stubbed, on a modified synthetic
    sample; not on Linux or a live sensor);
  * would be published differently from what was observed: NaN, infinity, sets, tuples, bytes or non-string keys in
    `attributes`, which the JSON dump would otherwise silently turn into null, lists, text or string keys;
  * holds an evidence event that violates `host_event.schema.json` although the `HostEvent` model accepted it (for
    example an event id that does not match its pattern).

  Strict mode raises `IncidentBuilderError` (chained to the internal rejection, then the original error) with nothing
  changed. Non-strict mode counts `matches_unserializable` (or `matches_unrepresentable` for a schema-invalid event),
  logs an error and keeps the call's other matches. A refused match takes no capacity. Valid non-ASCII text (Arabic,
  characters outside the Basic Multilingual Plane) is published unchanged and unescaped.
* `process()` is all-or-nothing for the builder's state ([Integration boundaries](#integration-boundaries)). `flush()`
  freezes incidents independently: a failure is counted (`build_errors`) and retried at the next flush. Non-strict mode
  returns the other versions. Strict mode raises `IncidentFlushError` after processing every incident: its `pending`
  holds exactly the versions the call would have returned, `failed` the failed incident ids, and `__cause__` the first
  failure.

### Publishing protocol
* `flush()` returns, in creation order, each incident's pending version unchanged, or freezes a new one when the
  content changed since the last acknowledged version. A version is frozen once: its `document` is the canonical
  JSON bytes, validated with Pydantic and the JSON Schema.
* At most one pending version per incident, numbered last acknowledged + 1. Changes while it is pending (closing, in
  A4a) go into the next version.
* `ack(p)` accepts only the exact current pending version; acknowledging the last acknowledged version again is a no-op;
  anything else raises and changes nothing. There is no "nack": after a failed or ambiguous write, resubmit the same
  frozen version, which `flush()` returns again. A version number is never reused for different bytes.
* **`ack` means a durable write.** A4a has no store: its tests acknowledge with test doubles. Nothing in A4a may deliver
  incidents to a real server, and an acknowledgement must never come from an HTTP response.
* Closing: an incident is due when the watermark (the newest event time seen; live, never later than the clock) reaches
  `match time + incident_window_seconds + close_grace_seconds` (5 s), or, live, when the clock reaches it plus
  `idle_close_seconds` (60 s) instead of the grace. Closing is sticky. Its state is released only when the closed
  version is acknowledged and, for an incident that a rollover closed, only once its own window is due (a repeat inside that
  window must still reach it, whenever the closed version was acknowledged). Both values are provisional until measured.
* **Closed version 1.** Normally version 1 is open and a later version closes the incident. An incident that is already
  due when it is first flushed (a late event, a jump in replayed event time, a quiet live host) is published as a closed
  version 1 only, with no intermediate open version. The contract allows it, and the server upsert in PR #12 and the
  mock server store the first version they receive whatever its status (checked by reading their code, not by posting
  to a running server).

### Integration boundaries
* **Builder atomicity is not pipeline atomicity.** When `process()` runs, `graph.apply` and `engine.evaluate` have
  already committed their own state. If `process()` raises, the engine will not report the detection again (the same
  event is a duplicate). It survives only if the caller keeps `result` and calls `process()` with it again before the
  next `apply` or `gc`, after removing the cause. For capacity that means acknowledging a closed version: an incident
  that is not yet due cannot be released, and a refused call does not advance the watermark. In strict mode a result
  that mixes fresh and suppressed matches is refused as a whole, and retrying it is refused again.
* **Incident ids** are protected in memory only, for retained ids and the last `remembered_ids` released ones. Durable
  uniqueness, across restarts or beyond that horizon, belongs to the store (A5).
* **Threshold evidence.** `EVIDENCE_TRUNCATED` from a threshold match means counted values without a bound witness.
  Other engine-side losses (evicted values, witnesses or keys, late events, sequence search limits) appear only in
  `EngineStats`, not in incidents.
* **Test-only publishing.** Nothing in A4a stores or sends an incident; tests acknowledge with test doubles. No output
  may reach a real server before A5 provides the durable write that `ack()` stands for.
* **A refused match is lost to the pipeline.** Admission is a builder-level decision. The engine has already consumed
  the event, and A4a keeps no raw telemetry, so the detection cannot be recovered from the builder. What to do with
  malformed sensor data (reject at the adapter, quarantine it, keep the raw record in the store, report it in the
  heartbeat) needs a policy agreed between the adapters, endpoint-core, the store (A5) and the agent loop (A8).
* **Handling a partial flush failure (for A5/A8).** A build error at `flush()` should not occur after admission, but
  if one does it is isolated to its incident:

  ```python
  try:
      available = builder.flush()
  except IncidentFlushError as error:
      available = error.pending                  # immutable, exactly what flush() would have returned
      log_failure(error.failed, error.__cause__)  # caller's own reporting
  for pending in available:
      store.commit(pending)                      # durable write (A5)
      builder.ack(pending)
  ```
  Nothing is acknowledged or discarded automatically; failed incidents are retried at every flush and keep their
  version numbers. An incident that fails forever keeps its capacity slot: releasing it is a later policy (A4b/A5).

### Statistics
`builder.stats()` returns `BuilderStats`: `incidents_created`, `incidents_released`, `versions_frozen`,
`versions_acked`, `acks_duplicate`, `acks_rejected`, `build_errors`, `matches_unrepresentable`,
`matches_unserializable`, `matches_dropped_capacity`, `repeats_unsupported`, `evidence_truncated`, `nodes_truncated`, `connections_omitted`,
`threshold_values_unwitnessed`, `ids_redrawn`, and (A4b-B) `merges_fresh`, `matches_duplicate`, `merges_overflowed`,
`repeats_merged`, `repeats_duplicate`, `repeats_orphaned`, `orphans_promoted`, `context_added`, `context_truncated`,
`context_rejected`, `late_additions`, `suppression_records_lost`, `suppression_records_unrecordable`; `repeats_unsupported` now counts only a
`SuppressedMatch` without its `EngineMatch`. `state_sizes()` and `state_bounds()` report incidents and pending
versions; `retained_sizes()` and `retained_bounds()` (A4b-A) additionally report snapshots, snapshot nodes, parent
lookups, snapshot events, retained matches and tombstones.

### Measured cost (synthetic)
One Windows machine, Python 3.13, events shaped like the Linux adapter's: an incident with 200 evidence events retains
about 285 KiB of builder state (its document is 155 KiB of JSON), so the 64-incident bound is about 18 MiB. Freezing
one such version (Pydantic and JSON Schema validation) took 34 to 64 ms. Admitting one such match took 44 to 59 ms,
almost all of it the same validation; the encoding and faithfulness checks added a few milliseconds, within the
run-to-run noise. Whole-agent memory must still be measured in A8.

### Retained snapshot (A4b-A foundation, no behaviour change)
Each retained incident also keeps a detached `_Snapshot` of what its build read from the process graph: reduced copies
of at most 50 nodes and of the parent lookups on the matched path (the lists that grow with a process's activity are
emptied), at most 200 deep-copied evidence events, and the match rebuilt over those copies. It aliases neither the
graph nor the caller's objects, is released with the incident, and is not used by A4a (the document is built from it
once, at admission; a later A4b build can use it without the graph). `released` incidents leave a tombstone (root,
close time, last version) in the same bounded horizon as the remembered ids. `retained_sizes()` and `retained_bounds()`
report the counts; `state_sizes()` is unchanged.
**Measured cost (synthetic, Python 3.13 on Windows, tracemalloc after gc, median of 3 runs):** the snapshot roughly
doubles what an incident retains: a 6-event NX-LIN-001 incident 15.4 KiB -> 30.6 KiB, a 15-port threshold incident
35.6 KiB -> 75.6 KiB, a maximum-size incident (200 events, 50 nodes) 267 KiB -> 656 KiB. Scaled to the 64-incident
bound that is about 16.7 MiB -> 41.0 MiB for the measured workload. These are workload measurements, not a proven
absolute memory bound, and whole-agent memory must still be measured during A8 integration.
The overhead is accepted provisionally for A4b-A. It is the price of a graph-free rebuild; the possible duplication
between the stored body and the snapshot is to be reconsidered in A4b-B. Any reduction must never compromise snapshot
isolation, evidence fidelity or admission-time validation.

### Match consistency and event identity (A4b-B prerequisites)
Two checks stand between the engine and anything that will merge or repeat its detections (Omar's review of #23).
* **One event id, one content.** `events_agree(a, b)` is true only for the same object or for events that are equal *and*
  publish to the same JSON (plain `==` treats `1`, `1.0` and `True` alike). An `EngineMatch`/`SuppressedMatch` that binds one event
  id twice with different content is refused at construction; the builder also refuses a bound event that differs from
  the graph's copy of the same id. Identical copies are deduplicated, different ones are never substituted.
* **Internal consistency.** `check_match_consistency(match)` raises `ValueError` when a match contradicts its bound
  events, its rule or itself: bindings and event types follow the rule's steps (`hit_001..hit_N` for a threshold), the OS fits,
  `process_by_step` is the events' processes, `matched_at` is the latest bound time, `identity_inferred_event_ids` is exactly
  the bound events whose `identity_resolution` is not native, the response target is the target step's process (and
  absent when the rule has none), a threshold match counts one process and one group with `min_distinct <= distinct values <=
  distinct_count`, and the ancestry flags do not contradict each other. `SuppressedMatch.match`, when given, must pass it;
  `IncidentBuilder` runs it on every match it consumes and additionally cross-checks the graph facts it can read
  (placeholder lists and the root's parent flags).
* **What this does not prove.** It is structural. That the root is a real ancestor of the bound processes, that a sequence's
  order, lineage and window held, and that a threshold's count was true all need the original graph or the engine's state and
  are not re-derived. `EngineMatch` itself stays a permissive data object (tests and tools build partial ones); the engine builds its
  repeats without the O(bindings) check (a threshold storm creates one per event) and consumers run it when they rely on the metadata.
A malformed match that A4a accepted or classified differently is now refused with `matches_unrepresentable` (non-strict) or
`IncidentBuilderError` (strict); nothing is retained and `process()` stays all-or-nothing.

### Known limitations of A4a
* **No process is treated as known to have no parent.** Neither the contract nor the Linux adapter has a field that
  says so, and the meaning of parent PID 0 from a sensor is not established. A root without a parent identity is
  always reported as `PARENT_NOT_OBSERVED`, so a genuinely parentless process (for example PID 1) gets the gap too.
  The gap message says the ancestry is unknown and does not assert that a parent existed, although the code's name
  (the contract's only ancestry code) can be read that way.
* **`parent_process_instance_id` can state more than the relationships do.** A process node keeps the process graph's
  parent id even when its `PARENT_OF` link is omitted for lack of evidence, and the root can have been chosen through
  such a link. The contract does not say what the field asserts or give it a basis. Agreed reading: the field alone
  never verifies a lineage; consumers (M7 included) verify lineage from the published `relationships`, and a link
  without supporting evidence is unverifiable. Whether the contract should give the field a basis is still open.
* A parent link is supported only by the incident's own evidence. A cached event outside the context window is not
  added to support it.
* A match whose document cannot be published faithfully is refused, not repaired, and its detection is lost to the
  pipeline (see Integration boundaries).
* An incident whose build fails at every `flush()` (not expected after admission) keeps its capacity slot.
* (A4a, replaced by A4b-B) Every fresh match was its own incident and a `SuppressedMatch` was refused or counted
  `repeats_unsupported`; see [Aggregation](#aggregation-a4b-b) for the current behaviour.
* Nothing is added after the match except what a detection carries: later children, exits and connections of the
  process set are not attached (A4b-C).
* No persistence, outbox, delivery or restart handling (A5), no response gate (A6).
* The NX-LIN-001 incident fixture (`contracts/fixtures/incident_linux_l1.json`) does not follow from the events it
  embeds: its root's parent is never observed (the builder reports `PARENT_NOT_OBSERVED`, the fixture has no gap) and
  its `matched_at_utc` is 1 s after the latest bound event. The tests compare the structure and assert evidence quality
  separately; the fixture correction is a separate contracts change.
* If the graph loses a bound process's node between its start and the match (for example PID reuse plus retention),
  the builder shows the node the graph has now, which may be a placeholder, while the real start stays as matched
  evidence.

## Aggregation (A4b-B)
Three identities are kept apart: **grouping** (the root process: one open incident per root and generation),
**detection** (rule, trigger, bindings: one `rule_match` each) and **suppression** (the engine's key: `(rule, root)` for
single and sequence rules, `(rule, counting process)` for threshold rules; `engine.suppression_key(match)`).

| Input | What happens |
| --- | --- |
| Fresh match, root has an open incident (`matched_at < close_at`) | merged as one more `rule_match` (`merges_fresh`); severity = max, title of the first match of the top severity, techniques unioned, `detected_at_utc` = earliest, `close_at` = latest hit + its window; an identical detection is a no-op (`matches_duplicate`) |
| Fresh match, no open incident | new incident, `related_incident_ids` = the root's previous incident (one id, fixed at creation; retained or remembered tombstone) |
| Merge would exceed `max_rule_matches` (default 16), 50 protected processes or 200 bound events | **rollover**: a new related incident (`merges_overflowed`); required data is never truncated; the predecessor becomes **sticky-closing** (its next version is closed, its content is not rewritten, never reopened; its suppression keys can no longer extend its window, a valid late repeat can still add context as another closed version); a refused rollover changes nothing |
| Repeat whose suppression key an open incident owns | its bound events join as `context` (no `rule_match`; an already-bound event stays `matched`), `close_at` extends (not when closing); `repeats_merged` / `repeats_duplicate` |
| Repeat with no such owner (released, refused, dropped, past its window) | **orphan**: promoted on its own `EngineMatch` metadata (consistent, complete) as a detection, with an `OTHER` gap; refused like any unrepresentable match otherwise (`repeats_orphaned`, `orphans_promoted`) |
| Addition for an incident that is already closing (event time before `close_at`) | another **closed** version (`late_additions`); closure is sticky; released only when the last closed version is acknowledged and nothing newer is pending (a rollover-closed one also waits until its own window is due) |
| Repeat without `SuppressedMatch.match` | cannot be checked or merged: strict raises, non-strict counts `repeats_unsupported` |

* **Revalidation at consumption.** The engine's own repeats skip the structural check, so the builder runs, for every repeat:
  `check_suppressed_consistency` (outer and inner detection agree, `check_match_consistency`), endpoint and OS identity,
  the graph facts (placeholders, root parent flags), event identity against the retained evidence (`events_agree`), and for
  every event the repeat adds: publication as observed and `host_event.schema.json`. A merge of a fresh match or an orphan gets
  the full admission build (`_preflight`). A repeat is merged **without** a full rebuild; the body is rebuilt from the
  snapshot once per frozen version, which is why an unpublishable event must be (and is) refused at admission.
  Structural validation does not prove that the engine's detection was correct.
* **Threshold counting capacity.** `check_match_consistency(match, limits)` and `check_suppressed_consistency(repeat, limits)` take
  the engine's configured `EngineLimits`; the builder passes `engine.limits` for fresh matches, repeats and orphans. With limits a
  threshold match is refused when `distinct_count` exceeds `max_values_per_key`, when it binds more than `max_threshold_bindings`
  hits, or when `distinct_count` exceeds the distinct values its hits show without a legitimate cause: the only cause is a cut at
  `max_threshold_bindings` (exactly that many hits bound, all but the trigger distinct values). A truncated match is therefore
  valid, and a counted value without a retained witness is not an error as such. Without limits (public construction of a
  `SuppressedMatch`) only the engine-independent checks run. This does not prove the engine's historical counting state.
* **Evidence.** One pool per incident keyed by event id; a contradiction is refused, copies are kept verbatim. Over 200 events
  context is dropped by class (matched never; lifecycle of the root and bound processes; lifecycle of other processes;
  activity) then by arrival; over 50 processes the non-protected ones go, with their events. After a merge the truncation
  gaps state the cap, not a count (a count is only a lower bound then). `context_truncated` / `context_rejected` count what was dropped.
  Context overflow alone never starts a continuation.
* **Response.** `local_response` never claims an outcome. One distinct (action, target): named as before. Several distinct targets:
  **no target is named**, the candidates are listed, and `response_candidates(incident_id)` returns them. A merge never
  retargets, and a published target is withdrawn rather than replaced. The response gate (A6) must fail closed on an ambiguous
  target and must not use an incident's first target as authority.
* **Optional suppression recorder** (`IncidentLimits.max_suppression_records`, default 0 = off, no state, no I/O): one
  `SuppressionOccurrence` per suppression handled, with a structured full SHA-256 `occurrence_id`, the rule id and version,
  endpoint and OS, root, counting process (threshold rules), trigger, matched time, the step bindings and ONE SHA-256 digest
  per bound event (`recorder.event_digest`, over the event's published representation; no event is copied), the
  disposition, and the first frozen version at or after handling. `evidence` says what THAT exact frozen version holds,
  compared by content: `complete` only when every bound event is in it with the recorded digest, otherwise `partial` or
  `none`; it stays `None` until a version is frozen. A later version is never assumed to keep the context, an existing
  frozen version is used when nothing new has to be published, and no version is ever created or changed for the recorder.
  `already_represented` refers to the incident snapshot at handling time (including what earlier items of the same
  `process()` call staged), not to any publication; it is `null` without an incident and for `promoted`.
  Size `max_suppression_records` to the repeats expected between two `flush()` + `ack()` rounds: a record waiting for its
  version cannot be drained, so a small buffer loses (and counts) the oldest. A `drain_suppression_records()` that raises
  has lost an unknown number of records (the writer must mark the file incomplete). Rejection reasons and ERROR logs name
  the error type and code point, never incident content. `drain_suppression_records()`
  returns the final records; `pending_suppression_records()` counts those still waiting for a version (counted, never
  emitted, at shutdown); `occurrence.to_record(recorder.producer_metadata())` is the JSON-ready dictionary (the lab writer owns
  the file, the summary line and all I/O). Limits: the buffer (`max_suppression_records`), at most the engine's binding limit
  per record, 1024 characters per identifier (`recorder.MAX_RECORD_TEXT`; never truncated); an occurrence that cannot be kept
  faithfully is counted in `suppression_records_lost` (of which `suppression_records_unrecordable`), as is every record the full
  buffer discards. A refused strict call is outside recording scope (it is rolled back as a whole; the retry is recorded).
  Deduplication is bounded by the buffer: reprocessing beyond it may legitimately produce another record with the same id and
  different observed content (the reader treats conflicting duplicates as an error: fail closed in format 1.0). Digests of the
  frozen evidence are kept (at most 200 per retained incident) only while recording is on; the cost per freeze is one
  canonical dump of each evidence event (not measured). The canonical form is NOT the publication canonicalizer.
* **Bounds.** `max_incidents`, `max_rule_matches` (per incident), 50 processes, 200 events, one remembered predecessor id; indexes
  (`root -> incident`, `suppression key -> incident`, `root -> released incident`) are bounded by those and `remembered_ids`;
  see `retained_sizes()` / `retained_bounds()`.
* **`max_rule_matches = 16` (provisional).** Chosen as a bound, not derived from measurement: it keeps the per-incident metadata
  that grows with each detection (rule matches, response candidates, suppression keys, the `rule_matches` list a reader must
  review) small and fixed. Evidence is capped at 200 events regardless, so it is not what keeps the document size bounded. A
  further detection rolls over into a related incident. To be revisited with lab data.
* **Resource measurements (workload measurements, not bounds).** Processing one repeat cost about 0.55-1.1 ms in the measured storms
  (300 and 3000 events of one threshold key); the A4b-A baseline measured about 8 microseconds but did not aggregate, so the figures are not comparable
  work. A saturated incident (200 events) retained about 566 KiB including the test pipe, and a 199 KB document took about 80 ms to
  flush. Whole-agent resource and throughput validation remains an A8 requirement.
* **Event-schema cache.** Each event a repeat adds is checked against `host_event.schema.json`; each builder remembers the
  SHA-256 digest (32 bytes, no event content) of events that passed, at most 2048 digests (about 0.2 MiB with dictionary overhead:
  now a byte-bounded structure); a failure is never cached and an event with different content has a different digest.
  The validation itself is unchanged and exact up to SHA-256 collision resistance. Reported by `retained_sizes()["schema_cache"]`.
* **Generations (PR #25 follow-up).** One generation per root accepts fresh matches (the newest, `_by_root`). A rollover marks its
  predecessor `superseded`; only the newest generation can later be the predecessor named in `related_incident_ids`, so
  acknowledging an older generation after a newer one never regresses the link, and a forgotten newer generation (tombstone
  evicted) is not replaced by an older one: the new incident then names none. A repeat's bound events must also be the events the
  graph holds (`events_agree`), and a process a repeat adds must be publishable, both checked at admission.
* **Behaviour that replaced A4a:** a strict result with a `SuppressedMatch` is no longer refused; two matches of one root are one incident;
  a duplicate detection is a no-op. Everything else (single-match documents, refusals of malformed matches, atomicity, frozen versions)
  is unchanged and checked by differential against the A4b-A baseline.
* **Limits.** A repeat adds its own bound events only (no neighbourhood of non-detection events: A4b-C). After a restart the indexes and tombstones are empty
  (an orphan repeat then has no predecessor link). Since the rollover closes the predecessor, only the newest incident of a root is open; a closed predecessor is retained until its original window is due and repeats follow their key's owner. A fresh detection older than the predecessor still joins the newest generation (no lower time bound; the successor's `detected_at_utc` can precede the predecessor's). A promoted orphan's root is checked against the graph (`root_consistency`): a contradicted root is refused, an unverifiable one is promoted with an `OTHER` gap, none is re-rooted.

## Durable publication and delivery (A5-1)
`store.py` (`IncidentStore`), `publisher.py` (`Publisher`) and `transport.py` (`Deliverer`). Import them from their modules; they
are not re-exported by the package. No new dependency (`httpx` was already declared). **Nothing here has run against a live
server, a real sensor or the PostgreSQL gateway; no test is Gate G1 evidence.**

```python
store = IncidentStore.open(path, StoreLimits(), endpoint_id="linux-vm-01", export_dir=None)   # exclusive; raises, never starts without a store
pipe_builder = IncidentBuilder(engine, os="linux", id_factory=store.new_incident_id)           # 128-bit ids, checked against retained rows
publisher = Publisher(pipe_builder, store)      # the ONLY caller of builder.ack(); publish() never raises for StoreFull/StoreError
deliverer = Deliverer(store, httpx.Client(verify=...), "https://nexus-server:8443/api/v1", token)   # base URL as in NEXUS_SERVER_URL
# loop: builder.process(...) ... ; publisher.publish() ; deliverer.tick() ; store.prune() every few minutes
```

**The durable boundary.** `builder.flush()` -> `store.persist(batch)` (one transaction, returns after `COMMIT`) -> `builder.ack(each)`.
`ack` means "these exact bytes are durably recorded by a store that will deliver them", not "the server has them". Any failure
(a limit, I/O, an exception after the `COMMIT` statement) means no ack: the builder returns the same frozen version at the next
`flush()` and the re-submission is a no-op if the first `COMMIT` did succeed. If a batch is refused by a limit or a conflict, each
version is judged on its own, so one version that can never fit does not hold back the others (it stays pending in the builder and
is counted as `refused`).

**Storage.** One SQLite file (`application_id` `0x4E585331`, `user_version` 1, WAL, `synchronous=FULL`, `locking_mode=EXCLUSIVE`) plus
`<path>.lock`; exactly one agent owns it (a second `open` raises `StoreLocked`; external `sqlite3` readers are blocked while the
agent runs, use `export_versions`). Every frozen version is its own **immutable** row `(incident_id, version)` with its exact bytes
and sha256; a trigger refuses `UPDATE` of those columns, a different document for an existing key raises `ImmutableViolation`.
There is no coalescing and no pending TTL. Bytes are sent and exported verbatim. Row states: `pending`, `delivered`, `rejected`,
`quarantined`, `corrupt`.

**Limits are logical.** `StoreLimits` (defaults are initial, **not measured**): `max_rows=2000`, `max_pending_rows=500`,
`max_logical_bytes=256 MiB`, `max_pending_bytes=64 MiB`, `max_document_bytes=2 MiB`, `keep_delivered_s=24 h`, `keep_rejected_rows=200`.
Logical bytes are the sum of the documents' lengths. The database, `-wal` and free pages can be larger; `stats().physical_bytes` is a
gauge, **not a bound**. Only delivered rows past `keep_delivered_s` (oldest first), then rejected rows beyond the newest
`keep_rejected_rows`, are pruned, and only as many as a refused batch needs (`prune()` removes all that are allowed, for a timer).
**`pending`, `quarantined` and `corrupt` rows are never pruned, and neither is a row whose `persist` has not been resolved**: `persist`
remembers the keys of every committed (or possibly committed) batch until the caller says `resolve(batch)` (the `Publisher` does,
after its acks), and a batch's own keys are never pruned to make room for the batch. When nothing can be freed `persist` raises
`StoreFull` (nothing written, counted in `store_refused`) and the builder keeps its pending version. A caller that uses `persist`
without `Publisher` must call `resolve` too.

**Delivery.** `POST <base>/incidents`, the stored bytes, `Authorization: Bearer`, redirects never followed, connect timeout 3 s and
read timeout 10 s. FIFO per incident: only the lowest `pending` version of an incident is due, so a transiently failing version
blocks its later versions (and nobody else's); a `rejected` or `quarantined` one does not. A version is `delivered` only after a 200
that names the same `incident_id` and `incident_version`; **`stale` and `duplicate` complete the protocol and prove nothing about what
the server stores** (it keeps only the latest version and does not compare content). Delivery is at-least-once, never exactly-once.

| Answer | Action |
|---|---|
| 200 naming this id and version | `delivered` (`stored`/`duplicate`/`stale`, `stale` counted as `acked_stale`) |
| 200 of another shape or another id/version | transient `bad_body` (backoff, not a 5xx) |
| 400 and other 4xx except 408/425/429 | permanent `rejected`, bytes kept, code `http_400:<12 hex of sha256(body)>` / `http_4xx`; others go on |
| 401, 403, TLS verification failure | global pause 60 s; no attempt consumed (configuration, not the row) |
| 408/425/429 | transient; `Retry-After` honoured up to 60 s |
| 5xx | transient; counts toward the row's poison streak |
| timeout, connection or DNS error | transient; the rest of the tick is skipped; no streak change |
| 1xx/3xx/other 2xx | transient `http_<status>` |

Backoff per row: 1 s doubling to 60 s with full jitter. **Outage versus poison row:** a row is quarantined only when it has 30
consecutive 5xx answers AND at least 3 other rows were delivered since that streak began; a whole-server outage has no witness, so
valid rows are never quarantined however long it lasts. A lone failing row stays `pending`, is counted as `suspect_rows` and blocks
its own incident's later versions (the accepted cost of not guessing). Quarantined rows keep their bytes; `requeue()` (or
`open(..., requeue_quarantined=True)`) returns them to `pending`. `last_code` and every log field come from a fixed vocabulary
(`http_<status>`, `timeout`, `connect_error`, `dns_error`, `tls_error`, `bad_body`): no exception text, URL, response body, token or incident
content is stored or logged.

**Opening a store.** Only confirmed corruption (`SQLITE_CORRUPT`/`SQLITE_NOTADB`, or `quick_check` failing) moves a store aside, and
only with `on_corrupt="quarantine"` (the default). Permission, busy, I/O, a read-only file system, a foreign `application_id`, another
endpoint, a newer `user_version` and a `-wal` without its database all **refuse** and leave every byte where it is; nothing creates an
empty replacement. The quarantine is crash-safe: a marker file `<path>.quarantine` naming the target set is written first, sidecars
(`-wal`, `-shm`, `-journal`) are moved before the main file to `<path>.corrupt-<utc>[-wal|...]`, and every `open` completes a pending
marker before it looks at anything else (so a crash between two renames can never leave a new database beside an old WAL). If a rename
fails the open raises and the marker stays. When a non-empty `-wal` exists, the file triple is first copied to `<path>.preopen-<utc>/`
(SQLite may replay and discard it); the copy is removed after a successful open and kept otherwise (also after a quarantine: SQLite itself
drops an invalid WAL when it closes, the copy is then the only record of it). Quarantined sets and preopen copies are never deleted
automatically. Files are created `0600` on POSIX; on Windows the per-user data directory ACL applies.

**Evaluation export (M7 revision 3).** The server keeps only the latest version of an incident, so historical bytes exist only here.
`export_versions(dest_dir, incident_ids=None, states=None)` writes each version's exact bytes to `<urlquoted incident_id>.v<version>.json`
(temp file, fsync, rename; never overwrites a different file) and appends `{incident_id, version, sha256, state, server_status,
persisted_utc}` to `manifest.jsonl` (idempotent; a changed state adds a line; the latest line for a key wins). With `export_dir` set at
`open`, a delivered or rejected row is exported before it is pruned and is kept if the export fails (`export_failed`, which can end in
`StoreFull`). Without it, only the retention window protects history: **M7 can then evaluate only versions still retained.** The lab runner
for recorder evaluation must set `export_dir` and export before the agent exits, **and only after the final `flush()` and
`publish()`**: a version still inside the builder is not in the store, so it cannot be exported. It must treat an
`ExportReport` with `failed > 0` or `corrupt > 0` as an **incomplete evidence set**, not a partial success. Without `export_dir`,
rejected rows pruned beyond `keep_rejected_rows` are gone for good (counted in `rejected_pruned`). **Locking:** `export_versions`
holds the store lock while it writes files, and `persist` can export inside its own lock when it has to prune to make room; the
number of rows is bounded (`max_rows`, 2000 by default), but a long export blocks the deliverer and the publisher for its duration.

**Restart.** Recoverable: persisted versions and their delivery state. **Not recoverable:** events never seen by a frozen version, the
process graph, rule-engine and suppression state, builder state (open incidents are not continued; the last persisted version of an
interrupted incident is delivered with its `open` status and nothing closes it), versions frozen but never committed.

**Test.**
```powershell
pytest endpoint-core/tests/test_store_a5.py endpoint-core/tests/test_publisher_a5.py endpoint-core/tests/test_delivery_a5.py
```
* *Harness U:* temp SQLite and `httpx.MockTransport` (no network); fault injection (a TEMP trigger, a connection proxy, a driver error
  code) is **synthetic**, standing in for I/O errors a test host cannot produce.
* *Harness S:* a loopback stdlib `http.server` stub with scripted 5xx, abrupt close and a slow response (real sockets, no outside network).
* *Harness M:* `tools/mock_server.py` behind a Starlette `TestClient` (it validates incidents against `incident.schema.json`; CI installs
  `fastapi`). *Run against the mock server by hand:* `python tools/mock_server.py --port 8000`, then
  `Deliverer(store, httpx.Client(), "http://127.0.0.1:8000/api/v1", "devtoken")`.
* Not covered: physical file-size guarantees, real network faults, live sensors, Windows file-lock behaviour
  beyond what runs on the developer's host. **CI runs on Linux only, so the Windows `msvcrt` lock path is not exercised by CI**
  (it has run only on the developer's Windows host), and the Linux `flock` path has run only in CI. The agent loop that wires these blocks to an adapter is [A8](#agent-runtime-a8).

## Configuration, heartbeat and telemetry (A5-2)
`config.py` (`load_config`, `AgentConfig`, `open_store`), `transport.py` (`build_client`, `HeartbeatSender`), `clock.py`
(`ClockOffset`), `telemetry.py` (`Telemetry`) and `runtime.py` (the `AgentRuntime` interface; its module docstring lists how
the blocks are built). **Nothing here has run against a live server or sensor; no test is Gate G1 evidence.**

**Configuration.** Every variable is listed in [`.env.example`](.env.example). The agent reads the process environment and
loads no file. A missing or malformed value, or an unknown `NEXUS_STORE_*` name, raises `ConfigError`, which names the
variable and never quotes its value. The token variable is `NEXUS_ENDPOINT_TOKEN_FILE` (preferred) or
`NEXUS_ENDPOINT_TOKEN`. These names and `NEXUS_CA_BUNDLE` are **the standard for both endpoint agents**. `endpoint-linux/`
still uses `NEXUS_TOKEN` and `NEXUS_CA_FILE`, which are **not read** here, and moves to the standard names when it
starts the agent runtime.
On POSIX a token file that group or others can access is **refused**: it must be owned by the agent's user, mode 600 or
400. On Windows nothing is checked, so protect it with the ACL.

**TLS.** HTTPS with certificate and hostname verification; there is no switch that turns it off and no fallback to HTTP.
`NEXUS_CA_BUNDLE` replaces the system trust store. Proxy and certificate variables of the host are ignored. `http://` needs
`NEXUS_ALLOW_INSECURE_HTTP=1` and logs a warning. `NEXUS_SERVER_URL` must end in `/api/v1`: a wrong base would answer 404,
which delivery treats as a permanent rejection. A 401, 403 or TLS failure pauses delivery for 60 s without consuming an
attempt. The endpoint sends its token only to a verified server; the heartbeat keeps trying every 30 s.

**Server side of the lab** (on the gateway; `server/gen_cert.sh` is not implemented yet):
```bash
openssl req -x509 -newkey rsa:2048 -nodes -days 365 -keyout server.key -out server.crt \
  -subj "/CN=nexus-server" -addext "subjectAltName=DNS:nexus-server,IP:<server ip>"
python -m server.manage init-db                                  # needs NEXUS_DB_URL
python -m server.manage gen-token linux-vm-01 --os linux > endpoint.token     # printed once; only its hash is stored
```
Copy `server.crt` (not the key) to the endpoint as `NEXUS_CA_BUNDLE` and `endpoint.token` as `NEXUS_ENDPOINT_TOKEN_FILE`
(`chmod 600`, then delete the copy on the server). Running `gen-token` again replaces the token.

**Heartbeat and clock offset.** Every 30 s, timeout 5 s. `clock_offset_ms = endpoint_clock - server_clock` (positive: the
endpoint is ahead), from `(t0 + t1) / 2 - server_time_utc` with the round trip timed on the monotonic clock. The reported
value is that of the smallest round trip among at most 8 samples younger than 5 minutes; round trips over 1000 ms are
discarded; a wall-clock step over 200 ms (checked at every `tick()`) discards every sample. With no sample the field is
omitted. **No precision is claimed.** The value in a heartbeat comes from earlier round trips, so the first one has none.
The heartbeat and delivery share no state: a failure or pause of one does not stop the other. On one thread a request in
flight still delays the next step (see "For the runtime").

**Telemetry.** `Telemetry.tick()` logs one JSON object every 60 s and at once on a state change, with four separate
categories: `delivery_failures`, `quarantine`, `rejection` and `data_loss`. It holds counts and fixed codes only.
`data_loss.runtime` appears when the agent refused or failed on an event (`events_rejected`, `event_errors`) or its adapter
reports `losses()`.
`outbox_depth` is the number of pending rows. `sensor_status` is `degraded` while a persist was refused in the last 5 min,
pending rows or bytes are above 80 % of their cap, rows have waited 10 min without one successful delivery, quarantined or
corrupt rows exist, this run moved an unreadable store aside, or the files are larger than 150 % of the logical cap.
Rejected rows and builder drop counters are logged but do not change the status.

**For the runtime (A8).** The `runtime.py` docstring is the reference for the wiring. In short:
* Three threads: a reader for the adapter feeding a bounded queue, a loop thread (graph, engine, builder, publisher;
  `on_events` and `tick`) and an I/O thread (delivery, telemetry, heartbeat) with `Deliverer(..., max_per_tick=1)` so that
  a backlog cannot starve the heartbeat.
* The Linux adapter's `events()` blocks and yields nothing while idle, so it cannot share a thread with `tick()`.
* `events_per_minute` and `dropped_events` stay unset until the adapter has real counters.
* Give the graph, engine and builder `clock=` (UTC now, the endpoint's own clock, not corrected by the heartbeat offset),
  or incident windows close only when a later event arrives. Keep that clock synchronized: a step closes windows early or
  late.
* Pass the host's addresses as `ip_addresses`: the correlator scores a connection against them.

**Test.**
```powershell
pytest endpoint-core/tests/test_config_a5.py endpoint-core/tests/test_heartbeat_a5.py
```
* `test_config_a5.py`: configuration, token file, redirects, token absent from logs and store, and **real TLS handshakes on
  loopback** (they need the `openssl` command and are skipped without it).
* `test_heartbeat_a5.py`: clock offset with injected clocks, the heartbeat document, independence from delivery, status mapping.
* `test_server_a5.py`: the **real API, registry and correlator on PostgreSQL** (delivery answers, stored offset, L1 fixture
  to `matched`). **It is skipped without the server packages and `NEXUS_TEST_DB_URL`**; the CI `server` job runs it. To run
  it locally:
  ```bash
  pip install -e . && pip install -r server/requirements.txt && pip install -e ./endpoint-core
  NEXUS_TEST_DB_URL=postgresql+psycopg://<user>:<password>@localhost:5432/nexus_test pytest endpoint-core/tests/test_server_a5.py -rs
  ```

## Agent runtime (A8)
`agent.py`: `Agent(adapter, config)` implements `runtime.AgentRuntime`: adapter events, process graph, rule engine,
incident builder, durable store, delivery and heartbeat. **It takes no response action and polls no commands.** An adapter
is any object whose `events()` returns a blocking stream of `HostEvent`s for `NEXUS_ENDPOINT_ID`.

**Run** (from an agent entry point, which also sets up logging):
```python
import signal

from nexus_endpoint_core.agent import Agent
from nexus_endpoint_core.config import load_config

config = load_config(os_name="linux")
agent = Agent(MyAdapter(endpoint_id=config.endpoint_id), config)
signal.signal(signal.SIGTERM, lambda *_: agent.stop())
agent.run()                                   # blocks until stop(); closes the store
```
Besides the [A5-2 settings](#configuration-heartbeat-and-telemetry-a5-2) it needs `NEXUS_RULES_DIR` and reads
`NEXUS_HOST_IPS`. Rules that fail to load or are disabled stop it from starting. Without `NEXUS_HOST_IPS` the heartbeat
reports the local address of the route to the server (found with a UDP `connect`, which sends nothing). On a host with
several networks that may not be the monitored one, and the correlator would then score against the wrong address: set
`NEXUS_HOST_IPS`.

**Threads.** A reader (`events()` into a queue of 10,000 events, nothing else), the loop thread that called `run()` (graph,
engine, builder, publisher; at most 200 events between publishes, timers every second, store pruning every 5 minutes) and
an I/O thread (one delivery request per turn, telemetry, heartbeat).

**When something fails**

| What | Result |
|---|---|
| The queue is full | the reader waits, so the sensor's export file is the buffer (rotation can then lose lines); the next heartbeat says `degraded` |
| `events()` ends or raises | heartbeat `down`, not restarted; delivery goes on |
| One event is refused or breaks processing | counted, logged by exception type, skipped |
| Publishing or pruning fails | counted, retried; the other step still runs |
| The server is unreachable | incidents stay in the store and are delivered later, also by the next run |
| `MemoryError` | `run()` closes the agent and raises: let the service manager restart it |

`stop()` ends the run: events already read are processed and published, undelivered versions stay in the store, and open
incidents are not given a made-up closing version. A request in flight is waited for (up to 30 s).

`events_per_minute` and `dropped_events` are **not sent**: no adapter has real counters for them yet. `Agent.counters()`
(events processed and rejected, reader stalls, step errors) is logged every 5 minutes.

**Test.**
```powershell
pytest endpoint-core/tests/test_agent_a8.py
```
A stand-in adapter replays the Linux L1 fixture; the server is `tools/mock_server.py` in process or a scripted transport.
**No sensor, lab, real server or process restart under a service manager has been exercised.**
