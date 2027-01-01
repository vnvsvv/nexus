# NEXUS Linux endpoint

The Tetragon JSONL adapter uses shared `nexus_contracts` models and checks
the serialized event against the canonical JSON Schema before yielding it.

## Run

From the repository root, create a Python 3.11+ environment. Install the
shared contracts and test dependencies first, then install Endpoint Core for
the Linux regression tests.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[tools]"
python -m pip install -e ./endpoint-core
```

`main.py` has two modes:

- Without `--jsonl-out`, it runs the **live agent**: Tetragon log, then
  Endpoint Core's shared agent (process graph, rules, incidents, durable
  store), then the gateway. See [Live agent](#live-agent).
- With `--jsonl-out`, it writes HostEvents to a file, with no detection and
  no server. This mode is unchanged.

Follow the live Tetragon export into a file from the repository root.

```bash
capture_dir=$(mktemp -d)
python endpoint-linux/main.py --jsonl-out "$capture_dir/events.jsonl"
```

Use `--tetragon-log PATH` and `--endpoint-id ID` to override
`NEXUS_TETRAGON_LOG` and `NEXUS_ENDPOINT_ID`. With `--jsonl-out`, the runner starts at byte zero
and follows the log until interrupted. Add `--replay` to stop at EOF.
The output file must be new. The runner creates it with mode `0600` and
omits command lines by default. Diagnostics log reasons without raw event
data in either mode. Keep all JSONL and original sensor logs outside the
repository. [Environment example](.env.example)

Use the sanitized TCP sample for a finite schema smoke test.

```bash
capture_dir=$(mktemp -d)
python endpoint-linux/main.py --replay \
  --tetragon-log endpoint-linux/tests/data/sanitized_tetragon_v1_8_0_tcp_connect_loopback.jsonl \
  --jsonl-out "$capture_dir/events.jsonl"
```

For trusted local capture or replay, add `--include-command-line`. The file
retains the adapter's command lines, which can contain credentials and other
private arguments. Keep it in a directory restricted to your account. The
default export still contains telemetry such as process IDs, file paths, and
network addresses. Share it only with authorized recipients. The Python
iterator always yields the original HostEvents with their available command
lines.

```bash
PYTHONPATH=endpoint-linux python - <<'PY'
from tetragon_adapter import TetragonAdapter

adapter = TetragonAdapter(
    "endpoint-linux/tests/data/sanitized_tetragon_v1_8_0_tcp_connect_loopback.jsonl",
    follow=False,
)
for event in adapter.events():
    print(event.model_dump_json(by_alias=True, exclude_none=True))
PY
```

For a continuous reader, instantiate `TetragonAdapter()` and consume its
`events()` iterator. It starts with the current export at
`/var/log/tetragon/tetragon.log` and waits for additions. Use a single consumer
per adapter and close the iterator to release its file descriptor. Each
`raw_ref` carries the export path, device, inode, generation and byte offset.
On rename rotation, the adapter opens the replacement while the old file is
still open, then drains the old file through its final observed EOF. Writes
to the old inode after that final read can still be missed. Copytruncate can
overwrite unread bytes, and a rewrite with identical head and tail checks
can escape detection. Multiple rotations between polls can skip an
intermediate file. The reader follows the current path and does not scan
archives.

### Restart replay

With `--jsonl-out` (and the adapter's default), a restart reads the current
export from byte zero and generates fresh event IDs. The live agent starts at
the end instead (see below). A stable ID would need to distinguish individual raw records as well as
multiple events from one record, such as a combined read/write check. A raw
content hash can merge identical observations, and `raw_ref` includes file
coordinates and a generation counter that starts over on restart. A durable
checkpoint would need a way to validate the file and offset after rotation
and advance only after the consumer has durably accepted the events.

### Live agent

```bash
python endpoint-linux/main.py --env-file /etc/nexus/agent.env
```

The settings are Endpoint Core's `NEXUS_*` variables, listed in
[endpoint-core/.env.example](../endpoint-core/.env.example). Start from this
package's [.env.example](.env.example), with placeholders only. The live
agent reads `NEXUS_ENDPOINT_TOKEN_FILE` (preferred) or `NEXUS_ENDPOINT_TOKEN`,
and `NEXUS_CA_BUNDLE`. It does not read the manual sender's `NEXUS_TOKEN` or
`NEXUS_CA_FILE`.

`--env-file` follows the same rules as the Windows agent: only `NEXUS_NAME=value`
lines and comments are accepted, values are taken literally, and a variable
that is already set in the environment wins. `NEXUS_TETRAGON_LOG` can also be
set there. `--endpoint-id` must match `NEXUS_ENDPOINT_ID` if given. `--replay`
is refused without `--jsonl-out`.

What the agent does:

- **Where it starts reading.** It reads the Tetragon log from its **end**.
  Lines already in the log are never read. If the last line is incomplete, its
  rest is skipped and counted as `partial_line_at_start`. If the log does not
  exist yet, the agent logs `waiting_for_log` and reads the log from its start
  once it appears. After a rotation, the new file is read from its start. A
  truncated (copytruncate) file is also read again from its start.
- **The `ready` line.** It logs
  `{"status": "ready", "mode": "live", "endpoint_id": ...}` once the start
  position is set. **Start a scenario only after this line.**
- **Stopping.** SIGINT (Ctrl+C) and SIGTERM stop it cleanly. It logs a
  `stopped` line with its counters and the adapter's losses: the records that
  did not become an event, by fixed reason code.
- **What it doesn't do.** It runs no response action and polls no command.
  `NEXUS_DRY_RUN` stays `true` by default.
- **Logs.** They are JSON lines on stderr. An exception is named by its type
  only. The adapter's diagnostics keep only the sensor and the reason: never
  the raw record, command lines or the token. Core's own lines can contain
  folder paths and process instance IDs.
- **Exit codes:**
  - `0`: stopped by a signal.
  - `2`: a configuration error. The message names the setting, never its value.
  - `1`: the Tetragon log exists but cannot be read (for example without
    root), or the store cannot be used (for example another agent holds it).

Limits:

- **Activity while the agent is stopped is not seen**, and neither is anything
  written before it started. A restart does not send the earlier incidents
  again: the store keeps what was delivered, and the old log lines are not
  read again.
- A process that started before the agent has no start event. If it is part
  of a detection, Core shows it as a placeholder with its gaps, for example
  `PARENT_NOT_OBSERVED`; no parent or start event is made up. NX-LIN-001 and
  NX-LIN-003 need the start event, so they cannot fire for such a process;
  NX-LIN-002 can.
- The rotation limits above apply unchanged.
- This mode is tested with synthetic Tetragon records and the repository's mock
  server, plus **one live L1 smoke test** in the lab. See
  [Live agent in the lab](#live-agent-in-the-lab) for the result and for what
  is still not tested live.

## Test with fixtures

```bash
python tools/validate_fixtures.py
PYTHONPATH=.:endpoint-linux python -m pytest tests/ endpoint-linux/tests/
```

The capture notes describe the sanitized TCP, lifecycle, and file permission
samples and the independent observations used to check them. Synthetic tests
cover recovery and identity edge cases. [Capture notes](tests/data/README.md)

## Offline reconstruction evaluation

Compare saved canonical L1, L2, and L3 incidents with independent Linux
scenario manifests and write deterministic Markdown and JSON reports. See the
[evaluation harness guide](nexus_eval/README.md) for setup, examples, metric
definitions, and fixture tests. The [scenario guide](../lab/scenarios/README.md#l2-and-l3)
covers offline L2/L3 verification and isolated-lab prerequisites.

For context-only runs, a lab run can save Core's suppression records with
`tools/suppression_record_writer.py`; see
[Context-only runs](nexus_eval/README.md#context-only-runs-m7).

### Recorder harness

`tools/recorder_harness.py` is a lab evaluation driver, not the agent loop. Its
`run` command reads HostEvent JSON Lines one by one and feeds them through the
real Core pieces: process graph, rule engine, incident builder, durable store
and publisher. It then drains Core's suppression records into `records.jsonl`,
exports the stored incident versions (every state except `corrupt`), combines
the export into one `incidents.json` for M7, and judges whether the evidence
set is complete.

It is offline. It sends nothing to a server, opens no socket and runs no
response action. **A replay supports no latency, drop-rate or resource
claims:** event time comes from the input file, not from a live sensor.

How Core is driven:

- Rules and the rule engine are strict. The incident builder is built with
  `strict=False`. No clock is passed, so only event time counts.
- One publish round per second of event time, plus exactly one after the last
  event. Each round is followed by a drain of the suppression records. The event
  that reaches the next second goes through the builder first, then its round
  runs, so that round already holds what this event changed.
- Incidents still open at the end stay open. The harness never writes a
  closing version.

Run it from the repository root:

```bash
export PYTHONPATH=endpoint-linux
python3.11 endpoint-linux/tools/recorder_harness.py run \
  --events events.jsonl --manifests manifests/ \
  --endpoint-id linux-vm-01 --run-dir "$RUN" \
  --input-label synthetic --run-kind pilot
```

A measured (recorded lab capture) run also needs the commit in
`NEXUS_GIT_SHA` (see `.env.example`) and five metadata flags:

```bash
export NEXUS_GIT_SHA=$(git rev-parse HEAD)
python3.11 endpoint-linux/tools/recorder_harness.py run \
  --events events.jsonl --manifests manifests/ \
  --endpoint-id linux-vm-01 --run-dir "$RUN" \
  --input-label measured-replayed --run-kind official \
  --max-suppression-records 1024 \
  --capture-date 2026-12-01 --capture-host linux-vm-01 \
  --conversion-host linux-vm-01 --conversion-python 3.11.18 \
  --capture-sha256 <64 lowercase hex digits of the capture file>
```

`run` flags:

| Flag | Meaning |
|---|---|
| `--events FILE` | Required. HostEvent JSON Lines. Copied verbatim into the run folder; the copy is what is processed. |
| `--manifests DIR` | Required. Every `*.json` in it is copied as a scenario manifest. |
| `--endpoint-id ID` | Required. Lower-case letters, digits and `-`. |
| `--run-dir DIR` | Required. Must not exist yet, or be empty. |
| `--input-label synthetic\|measured-replayed` | Required. What the events are. |
| `--run-kind pilot\|official` | Required. An official run refuses synthetic input and needs `--max-suppression-records`. |
| `--max-suppression-records R` | Size of Core's suppression-record buffer (R). Pilot default 1024. |
| `--max-pending-rows N` | Store row limit (default 20000). Nothing delivers rows, so every row stays pending. |
| `--max-pending-bytes N` | Store pending-bytes limit (default: Core's, 64 MiB). |
| `--rules DIR` | Rule folder (default `contracts/rules`). |
| `--allow-dirty` | Lets a measured run start on a git tree with uncommitted changes; `run.json` marks it. |
| `--capture-date`, `--capture-host`, `--conversion-host`, `--conversion-python`, `--capture-sha256` | Required for measured input. Declared by the operator, **not verified by the harness**; `run.json` and `input/SOURCE.md` say so. The SHA-256 must be 64 lower-case hex digits. |

A measured run refuses to start when git is unavailable, when the tree has
uncommitted changes (unless `--allow-dirty`), or when `NEXUS_GIT_SHA` is unset
or differs from `git rev-parse HEAD`. A synthetic run only records these values.

`combine --export-dir DIR --out-dir DIR` re-runs the combine step on an
existing export folder. It refuses to overwrite an existing `incidents.json` or
`combine-report.json`. It checks the folder against its own manifest only, so
it labels the folder `export_folder: CONSISTENT` or `INCONSISTENT`, never the
evidence set: a version missing from both the folder and the manifest is not
visible to it. Only a `run` (its `run-status.json`) says whether an evidence set
is COMPLETE.

Exit codes of `run`:

- `0`: the evidence set is COMPLETE.
- `4`: INCOMPLETE. All outputs are written; read `run-status.json` for the reasons.
- `1`: refused to start. A refusal from the first checks (folder not empty,
  bad flag values, git rule, missing metadata) writes nothing and prints
  `{"refused": ...}` on stderr. A refusal during setup (for example a store
  that cannot be opened) writes a `REFUSED` status that lists every file and
  folder left behind.
- `2`: a missing, unknown or invalid flag (from the argument parser).

The last line on stdout of `run` is `{"evidence_set": ..., "reasons": [...]}`.

Exit codes of `combine`: `0` the export folder is CONSISTENT (this is not an
evidence-set verdict); `4` INCONSISTENT (outputs written; the problems are in
`combine-report.json`); `1` an output file already exists (nothing written);
`2` a flag error. Its last line on stdout is
`{"export_folder": ..., "reasons": [...]}`.

Reason codes (each one makes the evidence set INCOMPLETE):

| Code | Meaning |
|---|---|
| `INTERRUPTED` | Ctrl-C or SIGTERM stopped the input; the end steps still ran. |
| `HARNESS_ERROR` | An unexpected error stopped the input loop (only its type is recorded). |
| `BUILDER_ERROR` | The incident builder refused an event; input stopped there. |
| `EMPTY_INPUT` | The run read the whole input and processed no event (an empty file, only blank lines, or no line that was a valid event). Nothing is invented: `run.json` records `events_processed: 0`, and the status and end steps still ran. Not given when the loop stopped early, which has its own reason above. |
| `END_STEP_FAILED:<step>` | An end step raised: `final_publish`, `incidents_retained`, `export`, `writer_close`, `store_stats`, `store_close`, `combine` or `records_cross_check`. |
| `RECORD_FILE_INCOMPLETE` | The record writer's summary shows lost, pending or unwritten records (for example R was too small), or a record line cannot be read, or `records.jsonl` re-read after the writer closed is not what the writer wrote: it must have exactly one summary line, as its last line, equal to the writer's summary, and as many other lines as that summary counts records. |
| `RECORD_VERSION_NOT_EXPORTED` | A record names an incident version that is not in the export. |
| `VERSIONS_NOT_PERSISTED` | An incident version is still not in the store after the final round. |
| `EXPORT_FAILED`, `EXPORT_CORRUPT` | Core's export reported a failed or corrupt version. |
| `EXPORT_COUNT_MISMATCH` | The export holds a different number of versions than were inserted. |
| `COMBINE_FILE_MISSING`, `COMBINE_SHA256_MISMATCH`, `COMBINE_KEY_MISMATCH`, `COMBINE_MANIFEST_LINE_INVALID` | An exported file is missing, has the wrong hash, has the wrong id or version, or a manifest line is bad. |
| `IMMUTABLE_VIOLATION` | A version was resubmitted with different bytes. |
| `ACK_REFUSED` | The builder refused an acknowledgement. |
| `STORE_CORRUPT_ROWS` | The store reports corrupt rows. |

A setup refusal has the reason `REFUSED_TO_START`, and a run that is still
going (or was killed with SIGKILL) shows `run not finished`. Detection losses
are reported separately as `detection_loss` with the counters that caused it;
a run can have a complete evidence set and still have lost a detection.

Files in the run folder:

| File | Content |
|---|---|
| `run-status.json` | Written first as RUNNING (with the git commit and dirty flag), replaced at the end. |
| `run.json` | Commit, Python and package versions, flags, labels, run kind, R, capture SHA-256, M7 provenance, limits, all counters, record tracking, the SHA-256 of every other file, and the verdict. |
| `harness.log` | Private JSON-lines log of the harness and Core. The harness's own lines never contain exception text or tracebacks. Core's own log lines are not controlled by the harness: they contain process instance IDs and the rules path and may include error text. |
| `input/events.jsonl`, `input/SOURCE.md` | The processed input and where it came from. |
| `manifests/*.json` | The scenario manifests, copied verbatim. |
| `store/` | Core's store (`incidents.db` and the files Core keeps beside it). |
| `export/` | Core's export: one file per incident version plus `manifest.jsonl`. |
| `incidents.json`, `combine-report.json` | The combined list for M7 and the per-file check (`export_folder` labels the folder only). |
| `records.jsonl` | The suppression records, ending with a summary line once the writer is closed (a killed run has none). |

`run.json` (`cli`) and `input/SOURCE.md` record the absolute input paths given
on the command line. Check them before sharing a run folder.

Give the output to M7 as described in
[Run in the lab](nexus_eval/README.md#run-in-the-lab), with
`--provenance replayed` for measured input and `--provenance synthetic` for
synthetic input (`run.json` field `run.m7_provenance`).

Pilot and official runs: size R from pilot runs, then keep it identical across
one reported set of official runs. A too-small R makes a run INCOMPLETE
(`RECORD_FILE_INCOMPLETE`); it is not rescued by extra publish rounds. Keep
every run folder, including discarded runs: never delete them. The harness
itself never deletes anything except its own temporary status file.

Test with fixtures: `PYTHONPATH=.:endpoint-linux pytest -q
endpoint-linux/tests/test_recorder_harness.py` (synthetic events through real
Core).

## Run against mock server

The regression suite submits a labeled test incident to the repository's
mock API and checks bearer authentication, schema acceptance, duplicate
acknowledgment, and its `pending` correlation state. The mock exercises
the submission contract. Actual matching requires the real gateway.

To check API acceptance with a genuine L1 capture inside the isolated lab,
start the mock bound to loopback. In the sender's shell, enter the mock token
`devtoken` at the hidden prompt and point the sender at the mock.

```bash
python -m uvicorn tools.mock_server:app --host 127.0.0.1 --port 8000
```

```bash
export NEXUS_SERVER_URL=http://127.0.0.1:8000/api/v1
read -rs -p 'Mock bearer token: ' NEXUS_TOKEN
export NEXUS_TOKEN
python endpoint-linux/tools/post_manual_incident.py \
  --events "$capture_dir/events.jsonl" --manifest "$l1_manifest"
unset NEXUS_TOKEN
```

To point the live agent at the mock, start the mock as above. The Tetragon
log is readable by root only, so the agent runs as root, and its token file
must be owned by root with mode 600. Keep the settings, the token file and the
store in a folder that only root can access, outside `/lab`:

```bash
sudo install -d -m 700 /root/nexus-mock
printf 'devtoken\n' | sudo tee /root/nexus-mock/endpoint.token >/dev/null
sudo chmod 600 /root/nexus-mock/endpoint.token
sudo tee /root/nexus-mock/agent.env >/dev/null <<EOF
NEXUS_ENDPOINT_ID=linux-vm-01
NEXUS_TETRAGON_LOG=/var/log/tetragon/tetragon.log
NEXUS_SERVER_URL=http://127.0.0.1:8000/api/v1
NEXUS_ALLOW_INSECURE_HTTP=1
NEXUS_ENDPOINT_TOKEN_FILE=/root/nexus-mock/endpoint.token
NEXUS_STORE_PATH=/root/nexus-mock/agent.db
NEXUS_RULES_DIR=$PWD/contracts/rules
NEXUS_HOST_IPS=192.168.10.10
NEXUS_DRY_RUN=true
EOF
sudo env PYTHONPATH="$PWD:$PWD/endpoint-linux" "$(command -v python)" \
  endpoint-linux/main.py --env-file /root/nexus-mock/agent.env
```

`devtoken` is the mock's public test token: never use it for the real gateway.
The mock keeps incidents in memory only. `curl -s -H 'Authorization: Bearer
devtoken' http://127.0.0.1:8000/api/v1/incidents` lists what it received.

## Run in the lab

Use an account that can read Tetragon's file export. Enable the repository TCP
and file permission policies, then point the reader at the current log.
The sanitized VM captures cover four process starts and exits, three file
permission checks, and three IPv4 loopback TCP events. The original TCP
observations agreed with independent curl and server measurements. Routed
Linux-to-Windows and IPv6 traffic, fallback identity with genuine sensor
data, and live log rotation remain unverified.
[Tetragon policies](../lab/tetragon-policies/README.md)

### Live agent in the lab

The Tetragon log is readable by root only, so the lab run needs root:

1. Start the agent as root on linux-vm-01, with the gateway's settings in its
   env file (HTTPS, `NEXUS_CA_BUNDLE`, a root-owned token file with mode 600).
2. Wait for the `ready` line.
3. Open a **new terminal** and run the scenario there. The agent sees only
   what happens after `ready`: a process that started earlier, including the
   shell the scenario is started from, appears at most as a placeholder.
4. Stop the agent with Ctrl+C or SIGTERM after the incident has been
   delivered. Activity while the agent is stopped is not seen.

**Live test, 2027-01-01.** One L1 run at 12:37:20Z with a live Tetragon, the
agent at commit `3a2be73` and the server at `cd6e185`. linux-vm-01, nexus-gw
and windows-vm-01 all ran on one laptop, and the receiver was
`l1_receiver.py` on 192.168.20.10:8443.

- NX-LIN-001 fired, and the agent sent one incident automatically over TLS with
  the endpoint token: 1 delivery attempt, 1 delivered, no transient failures.
- The agent's telemetry line showed no losses.
- The server showed high confidence and 1 matched connection.

This is a lab smoke test, not evaluation evidence. Still not tested live: L2,
L3, log rotation, a restart during activity, long runs and the noise run.

### Gate G1

1. Start the standalone capture on the Linux VM. On the approved isolated lab
   network, run L1 from a second terminal with the same `NEXUS_ENDPOINT_ID`.
   Keep the private manifest path printed by the scenario.
   [L1 setup](../lab/scenarios/README.md#l1-on-the-isolated-lab)
2. Stop the capture after the run. Set `l1_manifest` to the manifest from that
   run. Build and validate the incident locally before submitting.

   ```bash
   python endpoint-linux/tools/post_manual_incident.py --validate-only \
     --events "$capture_dir/events.jsonl" --manifest "$l1_manifest"
   ```

3. For the real gateway, set `NEXUS_SERVER_URL` to its HTTPS API base and
   `NEXUS_CA_FILE` if the lab CA is outside the system trust store. Read the
   endpoint bearer token into `NEXUS_TOKEN` with a hidden prompt and run the
   sender without `--validate-only`. The sender removes command lines from
   process nodes and embedded HostEvents in the API payload, including when
   the local capture contains them. The in-memory incident retains those
   fields for local use. Terminal output contains only acknowledgment or
   error metadata. Reusing the same capture and network event preserves
   the incident ID for a manual retry.
4. Check the real gateway's incident view for the L1 connection in state
   `matched` with score at least `1.5`. Compare the Tetragon tuple with the
   manifest's curl tuple when available and with the gateway's conntrack
   record.

The fallback binds a single run using the manifest's process IDs, time window
and canary path. It derives edges and the connection from Tetragon HostEvents.
If Tetragon omits the source port, the manifest alone cannot supply it. A
missing parent link, an incomplete network event, or ambiguous evidence
prevents submission. PID/start-time probe associations are marked inferred
with an evidence gap. The fallback leaves endpoint response inactive.

The adapter preserves observed native exec IDs. PID/start-time fallback
requires one live cached candidate within 10 ms and compatible observed
identity fields. If fallback is unsafe, a usable raw ID is retained as
`identity_resolution=unknown`. A probe without a usable association stays
a diagnostic. An observed exit closes the execution even if its start has
yet to arrive. A late start for a retained closed execution stays a raw
diagnostic so it cannot reopen the process. PID history and exit tombstones
are bounded in memory. After eviction, starts that predate or coincide with
the newest evicted exit timestamp stay diagnostic. This can also suppress
unrelated delayed starts. Exits without a valid timestamp can only be
tracked while their identity remains cached.

File events describe permission checks with an explicit integer return
code of zero. Missing, malformed, and nonzero results stay raw diagnostics.
A combined read/write mask yields two events sharing a raw reference.
An unsupported mask also produces a diagnostic.

Successful binary hashes carry `hash_basis=path_at_collection`. The digest
describes bytes at the observed path when the adapter collects them. The
cache uses file metadata, and hashing skips unreadable, nonregular, changing,
or oversized files. The live capture included a nonzero exit code and a
signal. The sensor omitted the status on successful exits, so those events
carry no exit code.

Incomplete TCP tuples produce a structured warning with the raw reference and
the original UTF-8 JSONL in `raw_jsonl`. These warnings can contain process
arguments and other private telemetry. Keep them in a restricted sink if they
need to survive Tetragon log rotation. The adapter emits network events only
for complete observed tuples. Source-port recovery via `/proc` is outstanding.
Socket cookies can repeat across distinct records.
