# server/ — NEXUS gateway server (owner: Rakan)

Spec: `prompts/RAKAN-gateway-server.md`, `docs/02-CORRELATION.md` §5–6, `contracts/openapi.yaml`.

This is the skeleton only. Every module states its job and its roadmap step; none is implemented yet.

## Layout

| File | Job | Process | Roadmap |
|---|---|---|---|
| `config.py` | env vars + JSON-lines logging | all | R2 |
| `db.py` | 11 tables (SQLAlchemy Core), indexes, `create_all` | all | R2 |
| `manage.py` | `init-db`, `gen-token`, analyst accounts | admin CLI | R2, R3 |
| `api.py` | FastAPI for `openapi.yaml`, auth, SSE, incident view, `/auth/*`, `/ui` | `nexus-api` | R3 |
| `auth.py` | dashboard login: password hashing, sessions, CSRF/Origin checks | `nexus-api` | R3c |
| `gen_cert.sh` | self-signed TLS cert into `lab/pki/` (or the folder given); `NEXUS_CERT_DAYS`/`_CN`/`_SAN`, `NEXUS_CERT_FORCE=1` to replace; writes `.gitignore` `*` so the key is never committed | admin CLI | R3 |
| `registry.py` | conntrack parser + `conntrack -E` loop | `nexus-registry` | R4 |
| `correlator.py` | `correlate()`, pending retry, `pin()` | `nexus-correlator` | R5 (Gate G1) |
| `model.py` | SHA-256-pinned model bundle loading (`NEXUS_MODEL_DIR`, `NEXUS_MODEL_SHA256`) | `nexus-flows` | R6 |
| `flows.py` | NFStream capture, flow ↔ connection link, direction from conntrack, scope, scoring, insert (network alerts + dedupe: V5b) | `nexus-flows` | R6 |
| `ti.py` | TI feeds, incident enrichment, VirusTotal cache, `/ti/hashes` version | `nexus-ti` | R7 |
| `response.py` | gateway command worker, `nft` argv builder | `nexus-response` | R8 |
| `systemd/` | one unit per process (6) | | R9 |
| `deploy/setup-ti.sh` | installs and starts nexus-ti on the gateway; keys added last | admin (root) | R7 |
| `tests/` | one test file per module | | each step |

## Processes

Six small processes, one per component in `docs/01-ARCHITECTURE.md` §2.5 (AGENTS.md: "one process per service"). They share one PostgreSQL database and nothing else: no broker, no shared memory.

| Process | Wakes on | Linux privileges |
|---|---|---|
| `nexus-api` | HTTP requests | none |
| `nexus-registry` | conntrack events | `CAP_NET_ADMIN` |
| `nexus-flows` | captured packets | `CAP_NET_RAW`, `CAP_NET_ADMIN` |
| `nexus-correlator` | NOTIFY (incident stored, connection inserted) + 60 s timer | none |
| `nexus-ti` | NOTIFY (incident stored) + feed refresh timer | none (outbound internet only) |
| `nexus-response` | NOTIFY (command queued) + short poll | `CAP_NET_ADMIN` only |

Rules that keep this simple and recoverable:
1. **PostgreSQL is the queue.** Work is found by querying tables (`pending` correlations, unenriched incidents, `queued` gateway commands). `LISTEN/NOTIFY` only wakes a worker early; a lost notification is caught by the next sweep.
2. **Every worker sweeps on start-up**, so a crash or restart of any process loses no work. systemd restarts a failed process (`Restart=on-failure`).
3. **Writes are idempotent**, so re-running an item after a crash cannot duplicate results.
4. **One bad item never stops a loop**: it is logged and left for the next sweep.
5. **Least privilege:** the network-facing API has no capabilities. Only `nexus-response` can change nftables, and it re-validates every command, defaults to `dry_run=true`, and runs `nft` with fixed argument lists, never a shell string. Endpoint commands are never executed on the gateway; agents poll them.

## Run
Development only (R3a: incident upsert, heartbeat, incident view and list). From the repo root:
```bash
pip install -e . && pip install -r server/requirements.txt
export NEXUS_DB_URL=postgresql+psycopg://nexus:CHANGE_ME@localhost:5432/nexus NEXUS_DASHBOARD_TOKEN=...
python -m server.manage init-db                      # create tables (idempotent)
python -m server.manage gen-token linux-vm-01 --os linux   # prints the agent token once
uvicorn --factory server.api:create_app --port 8000  # TLS and port 8443 come in R3b
```
Correlator (R5), second terminal with the same `NEXUS_DB_URL`, plus `NEXUS_ENDPOINT_IPS`, `MATCH_TOLERANCE_SECONDS`, `PENDING_RETRY_SECONDS` (see `.env.example`):
```bash
python -m server.correlator     # sweeps on start, then on every NOTIFY nexus_incident / nexus_registry and every 60 s
```
On start it waits for PostgreSQL (same backoff as below), exits with code 1 if `incident_correlations` lacks `uq_inccorr_item` (see below), and logs a warning if no endpoint IP is known (neither `NEXUS_ENDPOINT_IPS` nor `endpoints.ip_addresses`), because then nothing can match. If the database goes away while it runs (restart, network), it logs `database unavailable, reconnecting`, retries after 1, 2, 4 ... 30 s (back to 1 s after a good sweep) and catches up with one sweep once it is back.
**Existing database created before R6 V5c:** `init-db` adds the flow and alert indexes (`ix_gwflows_conn`, `ix_netalerts_conn`, `ix_netalerts_created`) to existing tables; run it once after pulling.

**Existing database created before R5:** `init-db` does not alter existing tables. Add the correlator's unique key once (fails if duplicate rows already exist; delete them first):
```sql
ALTER TABLE incident_correlations ADD CONSTRAINT uq_inccorr_item
  UNIQUE (endpoint_id, incident_id, incident_version, connection_id);
```
Rollback: `ALTER TABLE incident_correlations DROP CONSTRAINT uq_inccorr_item;`

Final `unmatched` rows say why in `note`: `NO_QUALIFYING_GATEWAY_RECORD` (only weak candidates, listed with scores in `candidates`), `NO_GATEWAY_RECORD` (no candidate and registry coverage known healthy), `REGISTRY_COVERAGE_UNKNOWN` (no candidate, coverage not known). Coverage comes from the registry's health marker, table `registry_coverage` (server-only): one row per unbroken `conntrack -E` session. `alive_utc` moves forward about every 5 s, but only to the read time of the last line fully handled (to now only when nothing is waiting), so a backlog never claims unprocessed time. conntrack exiting, a non-event line from conntrack (e.g. the ENOBUFS warning: events lost), an IPv4 event line the parser rejects or a failed write starts a new row. With `net.netfilter.nf_conntrack_events=0` no row is written at all (logged at start). Rows that ended over 30 days ago are deleted at start-up. `NO_GATEWAY_RECORD` (docs/02 §5.3) needs all of: one row with `started_utc <= t - T` and `alive_utc >= t + T` (T = `MATCH_TOLERANCE_SECONDS`), a known endpoint clock offset (a heartbeat; a manual submit without one stays `REGISTRY_COVERAGE_UNKNOWN`), an IPv4 tuple, and no row with the same tuple (either direction) open during [t - T, t + T]. It does not prove that no packet reached the gateway: a connection whose first packet the gateway drops (a NEXUS block) has no conntrack record either. **Existing database:** run `init-db` once after pulling so the table exists (it only adds missing tables); the correlator refuses to start without it. Clock offset convention: `offset_ms = endpoint_clock - server_clock`, applied as `server_time = endpoint_time - offset_ms` when `|offset_ms| > 250`.

Endpoints so far: `POST /api/v1/incidents`, `POST /api/v1/endpoints/{id}/heartbeat`, `GET /api/v1/incidents` (list, filters `status`/`endpoint_id`/`severity`, `limit` 1-500, `offset`) and `GET /api/v1/incidents/{id}` (both dashboard token). R6: `GET /api/v1/network/alerts` (newest first, `linked` true/false, `limit` 1-500, default 100; each alert carries its flow), `GET /api/v1/network/flows/{flow_id}` (FlowRecord or 404) and `GET /api/v1/stream` (server-sent events `incident.created`, `incident.updated`, `network_alert.created`, named so the client listens per type; `data` is JSON `{type, id, payload_summary}`, a `: keep-alive` comment every 15 s, at most 10 open streams, 503 above). The stream also forwards `incident.updated` events that nexus-ti publishes on `NOTIFY nexus_event` after enrichment. A browser `EventSource` cannot send a bearer header, so the dashboard opens the stream with its session cookie; the stream ends (`: session ended`) once that session is logged out, revoked, disabled, expired or idle (it is re-checked every 15 s and does not count as activity). `EventSource` does not reconnect after a 401 or 503, so the dashboard must handle both. Behind a reverse proxy, turn response buffering off for `/api/v1/stream`. Sources of `incident.updated` (all on `NOTIFY nexus_event`, sent in the writer's transaction, `id` = incident_id, keys with no value left out): the correlator on every changed correlation row `{connection_id, correlation, gateway_connection_id, alerts_linked}` (`alerts_linked` only for `matched`); nexus-flows when a new linked flow is stored, once per incident whose current version is matched on that connection `{flow_id, gateway_connection_id, ml_label, duplicate_of}`; an analyst pin `{pinned, gateway_connection_id, alerts_linked}`; nexus-ti after enrichment `{enrichment, verdicts}`. There is no rate limit: a connection seen on both interfaces gives up to two flow events per 60 s segment, and the dashboard groups updates itself. `POST /api/v1/incidents/{incident_id}/correlations/{connection_id}/pin` (responder or dashboard token; cookie writes need CSRF) takes `{gateway_connection_id, note}` and turns an `ambiguous` correlation of the incident's current version into `matched`, `basis: inferred`, with the chosen candidate's score; the candidate list stays on the row and `note` becomes `analyst pinned by user:<name>: <note>` (the note is trimmed and must not be blank, at most 1000 characters; it is the only record of why that candidate was chosen, and it is not written to the log). Errors: 404 unknown incident or no correlation row for that connection, 409 the row is not ambiguous (a second pin included), 422 the id is not one of the stored candidates, 400 bad body. The same transaction links that gateway connection's unlinked network alerts to the incident (as a correlator match does) and sends `incident.updated` on `nexus_event`. The pin holds the incident row `FOR SHARE`, so a new incident version cannot be stored while it runs. The correlator never overwrites the pin, because it only rewrites pending rows. When a new incident version arrives and the correlator again finds the same connection `ambiguous` with the pinned gateway connection still among its candidates, it carries the pin over (P6): `matched`, `basis: inferred`, that candidate's new score, the analyst's note plus ` [carried from vN]` (N = the version the analyst pinned; a pending newer row does not hide the pin), and the same alert link and `incident.updated` as a match. A new version whose result is a single strong match, pending or unmatched is left as the correlator decided it. **A wrong pin cannot be corrected yet:** a second pin on the same row is 409. Correcting one is a manual DB job, not described here: it would have to reset the row and also unlink the network alerts the pin linked (`network_alerts.incident_id`), and a pin carried to newer versions would follow the old choice. The rest of `openapi.yaml` is TODO (R3b).

Threat intel (R7), third terminal with the same `NEXUS_DB_URL` (keys optional, see `.env.example`):
```bash
python -m server.ti                       # loads lab/ti/lab-indicators.csv, then feeds + enrichment loop
python -m server.manage ti-status         # feed health, VirusTotal budget, hash list version
python -m server.manage ti-refresh        # download the abuse.ch feeds now
python -m server.manage ti-import malwarebazaar ./recent.csv   # offline: a file you copied in
python -m server.manage ti-check --online # preflight: DB, lab file, keys, each feed, VirusTotal (EICAR)
```
How it works:
- **Feeds** go into `ti_indicators`: MalwareBazaar sha256 (the 48 h "recent" export, kept 30 days after it was last listed, so the list grows slowly and stays small), Feodo Tracker C2 IPs (the current blocklist replaces the old one), URLhaus malware hosts (domain or IP, URLs folded in, 30 days) and the lab file (tagged `lab-test`, never overwritten by a feed). Each download goes to a temp file and loads in one transaction; a failed download, an oversized file or an empty/HTML answer keeps the old rows and is shown as `failing` in `ti-status`. Refresh every `NEXUS_TI_REFRESH_HOURS` (6), retry a failed feed after 15 min. The schedule lives in `ti_state`, so a restart does not re-download.
- **abuse.ch needs a free Auth-Key** since 30 June 2025 (`NEXUS_ABUSECH_AUTH_KEY`, sent as the `Auth-Key` header and put in the URL where the template says `{auth_key}`). Without it, MalwareBazaar is skipped; everything else keeps working. The key never reaches logs or `ti_state`: our messages redact it, the `httpx`/`httpcore` loggers (which print request URLs at INFO) are set to WARNING, and redirects are followed by hand so the `Auth-Key` header is sent only to the configured host.
- **Enrichment:** for every stored incident version that has no `ti_enriched` row, nexus-ti extracts process/event `sha256`, the remote `ip:port` and `ip` of each connection (outbound: destination; inbound: source IP only) and DNS query names, looks them up in one query, and writes contract `Enrichment` rows to `incident_enrichment`. A hash nobody knows gets one honest `unknown` row (`source: local-ti`, `detail.virustotal: queued|disabled`); an IP or domain nobody knows gets no row. Then `NOTIFY nexus_event` with `{type: incident.updated, id, payload_summary}` for the SSE stream (R3b).
- **VirusTotal** (`NEXUS_VT_API_KEY`, optional): hashes nobody knows (`local-ti unknown`) and hashes only the lab file knows (EICAR) are looked up once ever; MalwareBazaar hits are already malicious and do not spend the budget. Limits: 4/min and 500/UTC day. Every request is counted in `ti_state` before it is sent (timeouts and 429 included), and the last minute's requests are restored into the bucket at start-up, so a restart does not reset either limit. The answer (compact summary, not the full JSON) is cached in `ti_lookups` and shown in every incident with the hash: it replaces a `local-ti unknown` row and sits beside a `lab-test` row. Verdicts: >= 3 engines malicious = `malicious`, 1-2 or any suspicious = `suspicious`, 0 = `clean`, not found = `unknown`. 429 backs off 60 s; 401/403 turns VirusTotal off until restart; a timeout, 5xx or malformed answer is not cached and that hash waits 10 min while the rest of the queue goes on. With the daily cap used up, the loop sleeps its normal 60 s.
- **API:** `GET /api/v1/ti/hashes` streams the sorted sha256 list (MalwareBazaar + lab, EICAR included) with an `ETag`; `If-None-Match` gives 304. The heartbeat answer's `ti_hashes_version` is the same version, so an agent knows when to refetch. `GET /incidents/{id}` shows the enrichment, most important verdict first. TI never blocks anything.

Known limits (by design for v1): `ti_indicators` has one row per `(type, value)` (§6 key), so when two feeds list the same IP or domain the last one loaded owns its source and tags, and a Feodo replace can drop an IP that URLhaus still lists until URLhaus reloads. Each incident version is enriched once; a feed loaded later does not update older incidents (a new incident version does). An empty but real feed file (only header comments) is accepted; an answer with data lines but no valid row is refused.

**Existing database created before R7:** run `python -m server.manage init-db` once, **before restarting `nexus-api`** on the new code: the API reads `ti_state` in the heartbeat and `incident_enrichment` in the incident view, and both fail until the tables exist. It creates the three new tables and adds `ti_indicators.last_seen` (`ALTER TABLE ... ADD COLUMN IF NOT EXISTS`, safe to repeat). nexus-ti refuses to start until this is done. Rollback: `DROP TABLE incident_enrichment, ti_enriched, ti_state; ALTER TABLE ti_indicators DROP COLUMN last_seen;`

## Test with fixtures
```bash
pip install -e . && pip install -r server/requirements.txt
python tools/validate_fixtures.py
pytest -q server/tests                                  # DB tests skip without a test DB
NEXUS_TEST_DB_URL=postgresql+psycopg://nexus:CHANGE_ME@localhost:5432/nexus_test pytest -q server/tests
```
The DB tests run only if the database name in `NEXUS_TEST_DB_URL` contains `test`. Each run creates its own schema (`nexus_pytest_<random>`) and drops it at the end, so nothing outside that schema is touched. A throwaway PostgreSQL for this (no install on the host):
`docker run --rm -d --name nexus-pg-test -e POSTGRES_USER=nexus -e POSTGRES_PASSWORD=CHANGE_ME -e POSTGRES_DB=nexus_test -p 5432:5432 postgres:16` (stop with `docker stop nexus-pg-test`).

`test_correlator.py` checks the pure decision core with the fixtures (no DB). `test_correlator_db.py` posts the L1 incident through the API, inserts `gateway_connection_example.json`, sweeps, and checks `matched` with score >= 1.5, pending then matched, unmatched after W, ambiguous on port reuse, one row per item, and NOTIFY wake-up.

`test_api.py` posts `incident_linux_l1.json` and `heartbeat_example.json`, and rebuilds `server_incident_view_linux_l1.json` from table rows, then checks the result equals the fixture (except `enrichment`, TODO R7) and validates against `server_incident_view.schema.json` and the Pydantic model.

`test_ti.py` parses abuse.ch-shaped samples (commented headers, quoted fields, bad rows, zip), extracts indicators from `incident_linux_l1.json`, checks VirusTotal verdicts, the 4/min bucket, 429/401 handling with `httpx.MockTransport` (no network), and, with a test DB: the L1 acceptance row (`192.168.20.10:8443`, `lab-test`, as in `server_incident_view_linux_l1.json`) in a schema-valid view, idempotent re-runs, new incident versions, replace vs 30-day retention, failed/empty/oversized downloads keeping old rows, the Auth-Key never stored or logged and not sent to a redirect on another host, the VirusTotal queue (lab hashes included), attempt counting and daily cap across a restart, failed lookups not blocking the queue, `NOTIFY nexus_event`, and `/ti/hashes` ETag/304 matching the heartbeat version.

`test_registry.py` feeds synthetic `conntrack -E -o timestamp,extended` lines (TCP NEW/DESTROY of scenario L1, UDP, ICMP, IPv6, garbage) through the parser, checks each row validates as `GatewayConnection`, that NEW + DESTROY of L1 rebuild `gateway_connection_example.json` (except the id and `flow_ids`), and, with a test DB, the insert, NOTIFY, close, replay idempotency and port reuse. Loopback connections (127.0.0.0/8 on either side, such as the gateway's own Postgres traffic) are skipped and never stored.

Replay your own conntrack lines into the database without a lab:
```bash
NEXUS_DB_URL=... python -m server.registry --conntrack-file lines.txt
```

## Run against mock server
TODO (R3+).

## Dashboard login (browser sessions, R3c)
Two ways in, and they never mix:

| Caller | Credential | Where it lives | CSRF check |
|---|---|---|---|
| Endpoint agent | `Authorization: Bearer <endpoint token>` (contract, unchanged) | agent `.env`, sha256 in `endpoints` | no |
| Scripts/tools | `Authorization: Bearer $NEXUS_DASHBOARD_TOKEN` (contract, unchanged) | gateway env only | no |
| Analyst in the browser | cookie `__Host-nexus_session` (Secure, HttpOnly, SameSite=Strict, Path=/) | random token in the cookie, sha256 in `analyst_sessions` | yes, on every non-GET |

A request with an `Authorization` header is always treated as bearer and never falls back to the cookie. An analyst session can read `GET /api/v1/incidents*` but can never call agent routes.

Routes (outside `/api/v1`, not in `openapi.yaml`):
- `POST /auth/login` `{"username","password"}` -> 200 `{"username","role","csrf_token","expires_utc"}` + cookie. Every failure (unknown user, wrong password, disabled, locked) is the same 401 `invalid credentials`. Needs an allowed `Origin`.
- `POST /auth/logout` -> 204, session revoked, cookie cleared.
- `GET /auth/session` -> the same body as login, or 401. The SPA calls it on load.

Rules:
- Sessions expire after `NEXUS_SESSION_IDLE_MINUTES` (30) without a request, or `NEXUS_SESSION_MAX_HOURS` (8) after login, whichever is first. Every login creates a new session.
- 5 wrong passwords in a row lock the account for 15 minutes. Failed logins are logged with `analyst_ref` (sha256 prefix of the submitted username), never the raw value.
- Cookie requests that change state need `X-CSRF-Token: <csrf_token>` **and** an `Origin` (or `Referer`) listed in `NEXUS_ALLOWED_ORIGINS`; otherwise 403 `csrf check failed`. With `NEXUS_ALLOWED_ORIGINS` empty, no cookie write and no login works (fail closed).
- Roles: `viewer` reads; `responder` also pins correlations and requests response actions (R5/R8). Wrong role = 403 `forbidden`. Manual actions record `requested_by = user:<username>` (dashboard token: `user:dashboard-token`, so that username is reserved).
- Passwords: stdlib scrypt (n=2^17, r=8, p=1, ~0.3 s), at least 12 characters, at most 2 hashed at a time.
- Every response gets `nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a CSP; `/api/v1` and `/auth` get `Cache-Control: no-store`; HSTS when `NEXUS_TLS_CERT` is set.

Accounts (no web UI for this):
```bash
python -m server.manage create-analyst rakan --role responder     # asks the password twice
python -m server.manage set-password rakan                        # also logs out everywhere
python -m server.manage disable-analyst rakan                     # blocks login, revokes sessions
python -m server.manage revoke-sessions rakan
```

Same-origin HTTPS (the cookie is `Secure`, so plain HTTP only works on localhost):
```bash
export NEXUS_ALLOWED_ORIGINS=https://nexus-server:8443 NEXUS_DASHBOARD_DIST=$PWD/dashboard/dist
server/gen_cert.sh               # lab/pki/server.key (600) + server.crt, 30 days, SAN nexus-server + 192.168.10.1; prints the SHA-256 fingerprint
export NEXUS_TLS_CERT=lab/pki/server.crt NEXUS_TLS_KEY=lab/pki/server.key
uvicorn --factory server.api:create_app --host 0.0.0.0 --port 8443 \
  --ssl-certfile "$NEXUS_TLS_CERT" --ssl-keyfile "$NEXUS_TLS_KEY"
```
Then open `https://nexus-server:8443/ui/`. `/ui` serves `NEXUS_DASHBOARD_DIST` with history fallback (unknown paths without a file extension get `index.html`); it is not mounted when the variable is unset. Tests: `server/tests/test_auth.py`.

### Response commands (R8a)
`POST /api/v1/response/commands` (responder or dashboard token; cookie writes need CSRF) checks and stores a manual command as `queued`, sends `NOTIFY nexus_response` (payload `command_id`) and answers 201 with the stored `ResponseCommand`. It never runs anything: endpoint agents poll `terminate_process` (R8b) and `nexus-response` runs gateway blocks (R8c).
- The body is a contract `ResponseCommand`. The server **ignores** the client's `command_id`, `requested_by`, `created_utc` and `status` and sets `cmd-<uuid>`, `requested_by(principal)`, now and `queued`. It stores the session's `analyst_id` (server-only column, null for the dashboard token).
- `dry_run` is forced on while `NEXUS_RESPONSE_DRY_RUN=true` (default). The shared dashboard token may only create dry runs (403 otherwise): a live command needs a responder session, so it names a person.
- Policy (`server/response.py`): each action takes exactly its params. `terminate_process` needs `endpoint_id`, `incident_id` and a `process_instance_id` of that incident; `pid`/`binary` are copied from the process node (a different client value = 400; `pid <= 4` = 400, the endpoint gate stays authoritative). Blocks: IPv4 inside `NEXUS_RESPONSE_ALLOWED_CIDRS`, never a gateway address, `NEXUS_RESPONSE_PROTECTED_CIDRS`, loopback, multicast, link-local or an address ending in `.0`/`.255` (the lab nets are /24, even if an allowed CIDR is broader); an empty `NEXUS_GATEWAY_IPS` stops the process at start-up; timeout defaults to `NEXUS_RESPONSE_DEFAULT_TIMEOUT`. `unblock` takes only `block_id` (the block's `command_id`) and copies its tuple. Rejected = 400 `response command rejected` with the reason.
- Caps: more than `NEXUS_RESPONSE_RATE_PER_MIN` commands per requester per minute, or a live block beyond `NEXUS_RESPONSE_MAX_ACTIVE_BLOCKS`, = 429. A block counts from its execution time (creation time until it runs) for its timeout; only a live unblock that did not end `denied`/`failed` frees its slot. NUL and other unsafe characters in the body = 400 `payload rejected`.
- Deploy check (Anas): if `SELECT analyst_id, username FROM analysts WHERE username='dashboard-token'` returns a row, the route answers 503. Check it with `python -m server.manage check-response` (exit 1 on a row; also prints the policy).
- `GET /api/v1/response/commands?limit=100` (any reader): `[{command, result}]`, newest first; `result` is left out until one exists.

Agent side (R8b, endpoint token only):
- `GET /api/v1/endpoints/{id}/commands`: that endpoint's `queued` commands (oldest first, at most 50) become `delivered` and are returned. Commands older than `NEXUS_COMMAND_TTL_SECONDS` (300) are never delivered (the R8c sweep will mark them `expired`). `FOR UPDATE SKIP LOCKED`, so overlapping polls never get the same command.
- `POST /api/v1/commands/{id}/result`: a contract `ResponseResult`; `command_id` must match the URL and `executor` must be the caller's endpoint_id (else 400). Unknown or another endpoint's command = 404. The first result is stored and the command becomes `completed`; the same result again = 200 `duplicate`; a different one = 409; a command not yet delivered (or expired) = 409.
- Both send `NOTIFY nexus_event` `{type: "response.updated", id: command_id, payload_summary}` for the SSE stream.

### Response worker (R8c)
`python -m server.response` (systemd: `server/systemd/nexus-response.service`) is the only process that changes nftables. It needs `CAP_NET_ADMIN` and the sets from `lab/gateway/gateway-setup.sh` (`table inet nexus`, `nexus_block_dst`).
- Wakes on `NOTIFY nexus_response` or every 30 s. Each queued gateway command is re-checked with the same policy as the API (denied with the reason if it fails now), executed, and gets a `ResponseResult` with `executor="gateway"`; the command becomes `completed`.
- `block_destination` and `block_connection`: `nft add element inet nexus nexus_block_dst { <dst_ip> . <tcp|udp> . <dst_port> timeout <n>s }`, so both block that destination for every source (say so in the UI). The drop rules in `lab/gateway/gateway-setup.sh` sit above `ct state established,related accept` (#43), so an established flow stops too. Only packets **to** the destination are dropped: TCP stalls, a UDP sender on the far side can keep sending. `unblock`: `nft delete element ...`; an element that already timed out = `executed`, `already expired`. The set holds one element per destination, so the worker keeps the database and the set in step: a second live block on a destination that a live block already holds is `denied` (the reason names the active `block_id`), and a live unblock runs `nft delete` only if its own block is in force; otherwise it is `executed` with `block not in force` and nft is not touched (so unblocking a dry-run or expired block never lifts a live one).
- Dry run (command `dry_run`, or `NEXUS_RESPONSE_DRY_RUN=true`): runs `nft --check` with the same arguments (validated against the live ruleset, nothing applied); result `dry_run` with `detail.argv` and `detail.check`; the command row is stored with `dry_run: true` when the gateway forced it. A dry-run unblock usually shows `No such file` in `detail.check`, because the dry-run block was never added: that is expected.
- Argument lists only, never a shell, 5 s timeout; a missing binary or timeout = `failed`.
- Start-up: re-adds every executed live block still in force with its remaining timeout (after a reboot or a ruleset reload, which empties the set). Reload the ruleset with `sudo nft -c -f /etc/nftables.conf && sudo nft -f /etc/nftables.conf`, never `systemctl restart nftables` (stopping it flushes filtering and NAT), then `sudo systemctl restart nexus-response`. The unit is also `PartOf=nftables.service`.
- Any command (gateway or endpoint) still `queued` after `NEXUS_COMMAND_TTL_SECONDS` (300) becomes `expired` and is never run, so a worker that was down does not apply old blocks when it comes back. A `delivered` command never expires: the endpoint's late result is still accepted.
- A row written around the API that is malformed (missing fields) is `denied`, never a crash loop; a block without `timeout_seconds` runs with the default. If nft fails during the start-up reconcile, it is retried on the next loops (5 tries).
- Survives a database outage (logs, backs off up to 60 s, reconnects).
- Emergency: `sudo nft flush set inet nexus nexus_block_dst`. Every element has a timeout anyway (default 600 s, max 86400 s). "In force" comes from the database, not the live set: after a flush (or a ruleset reload without a worker restart), also send an `unblock` for each active block, otherwise new blocks on those destinations are denied and the next worker restart puts the old ones back. Each result is `executed`, "already expired".
- Run only one worker: the in-force check is not serialized between processes, so never start `python -m server.response` by hand while the unit is running.

**Existing database created before R8:** run `python -m server.manage init-db` once before restarting `nexus-api`; it adds `response_commands.analyst_id` (`ADD COLUMN IF NOT EXISTS`, safe to repeat). Rollback: `ALTER TABLE response_commands DROP COLUMN analyst_id;`

### With the dashboard (development)
Bashar's dashboard dev server (`dashboard/`, Vite) proxies `/api/v1/incidents*` to `127.0.0.1:8000` and adds `Authorization: Bearer $NEXUS_MOCK_TOKEN`. To point it at this gateway instead of the mock, run the API on port 8000 as above and give both sides the same value: `NEXUS_DASHBOARD_TOKEN` here, `NEXUS_MOCK_TOKEN` in the dashboard shell. Then post an incident with an endpoint token (for example `tools/post_manual_incident.py`). For the lab the browser uses the session cookie above instead; the dashboard changes this needs are listed in `STATUS.md`.

`test_model.py` builds a 3-tree throwaway bundle in `tmp_path` and checks that a wrong or malformed `NEXUS_MODEL_SHA256` is refused before `model.joblib` is unpickled, that a bundle with another feature order or `feature_version` is refused, that a set but invalid `NEXUS_MODEL_DIR` never falls back to `DummyClassifier`, and that the fixture flow scores to a schema-valid `MLPrediction`.

## Run in the lab
By hand (G1 lab run): registry, correlator and API in three terminals, registry first (`NEXUS_DB_URL=... python -m server.registry` needs `CAP_NET_ADMIN` for `conntrack -E`; it runs `conntrack` with a fixed argument list and restarts it when it exits).

As services (R9), `server/systemd/`: one unit per process, each with its own least-privilege settings; the header of each unit has its install and rollback steps. Order: run `server/deploy/setup-ti.sh` first (user/group `nexus`, `/etc/nexus/nexus.env`, `init-db`), then
| unit | user | capabilities | needs in `/etc/nexus/nexus.env` |
|---|---|---|---|
| `nexus-registry.service` | `nexus-registry` | `CAP_NET_ADMIN` | `NEXUS_DB_URL`, `NEXUS_ENDPOINT_IPS`, `NEXUS_GATEWAY_IPS`, `NEXUS_INTERFACE_SUBNETS` |
| `nexus-correlator.service` | `nexus` | none | `NEXUS_DB_URL`, `NEXUS_ENDPOINT_IPS`, `MATCH_TOLERANCE_SECONDS`, `PENDING_RETRY_SECONDS` |
| `nexus-api.service` | `nexus` | none | `NEXUS_API_HOST`, `NEXUS_TLS_CERT`, `NEXUS_TLS_KEY` (under `/etc/nexus/pki`, not `/home`), `NEXUS_ALLOWED_ORIGINS` |
| `nexus-flows@IFACE.service` | `nexus-flows` | `CAP_NET_RAW`, `CAP_NET_ADMIN` | model + interface settings; one instance per capture NIC |
| `nexus-ti.service`, `nexus-response.service` | see their sections | | |

`nexus-api` refuses to start (`ExecStartPre=/usr/bin/test ...`) when `NEXUS_API_HOST` is empty or the cert or key is not readable by the `nexus` user, so a missing setting never makes it listen on every interface or serve plain HTTP. The TLS key is `nexus:nexus` mode 400 (owner only): `nexus-registry` and `nexus-flows` are also in group `nexus`, and flows parses untrusted packets. The API listens only on `NEXUS_API_HOST` (192.168.10.1 in the lab), which the management network 192.168.56.0/24 does not reach by default. The analyst's browser runs on the laptop host: add a route to the lab subnet through the gateway's management address (Windows, as admin: `route add 192.168.10.0 mask 255.255.255.0 192.168.56.10`) and open `https://192.168.10.1:8443`, which must then be the value in `NEXUS_ALLOWED_ORIGINS`. Rollback of flows: `systemctl disable --now nexus-flows@ens34 nexus-flows@ens35` (name each instance; `disable` takes no patterns).

The units are checked by `server/tests/test_systemd_units.py` (no root, no systemd needed); `systemd-analyze verify` on the gateway is the real check after install.

Flows (R6), one process per internal interface: `NEXUS_DB_URL=... python -m server.flows --interface ens-lin` (needs `CAP_NET_RAW`). Replay a capture instead: `--pcap file.pcap`. Turn GRO/LRO/GSO/TSO off on the capture interfaces first and check with `ethtool -k`, or packet sizes and bins are wrong. Run one process per internal interface: a routed connection is captured on both, and the copy on the connection's ingress interface is kept as primary (the other gets `duplicate_of`). A suspicious, routed, linked primary flow inserts one `network_alerts` row per connection and sends `NOTIFY nexus_alert` (payload `alert_id`); its `incident_id` comes from the correlator's matched row for that connection, now or when the correlator matches later. Unlinked suspicious flows raise no alert (counter `suspicious_unlinked`).

Threat intel (R7) on the gateway. Prerequisites (the script checks them and stops with a hint; it installs nothing):
```bash
# PostgreSQL 16 with a role and database "nexus" (lab/gateway/gateway-setup.sh installs PostgreSQL)
sudo -u postgres createuser -P nexus && sudo -u postgres createdb -O nexus nexus
sudo git clone https://github.com/vnvsvv/nexus /opt/nexus/repo     # not under /home: the unit has ProtectHome=true
sudo python3 -m venv /opt/nexus/venv                                # gateway-setup.sh already does this
cd /opt/nexus/repo && sudo /opt/nexus/venv/bin/pip install -e . -r server/requirements.txt   # run from the repo root (./ml path)
sudo chmod -R o+rX /opt/nexus                                        # the nexus user reads code + venv
```
`gateway-setup.sh` ends with a hint to `pip install -e /opt/nexus/repo/server`; server/ is not a package, use the line above. If the database password contains URL characters (`@ : / ? # & %`), percent-encode them in `NEXUS_DB_URL`. The env files are read literally (like systemd's `EnvironmentFile`): `$`, `&`, `;` and backticks are never expanded. If a `nexus` account with a login shell already exists the script stops (nexus-ti would run as that account); use a system account or set `NEXUS_ALLOW_LOGIN_USER=1`.

Then:
```bash
sudo server/deploy/setup-ti.sh          # user nexus, /etc/nexus/{nexus.env,nexus-ti.env}, init-db, lab file, unit, start, preflight
# LAST step, when you have the keys:
sudo nano /etc/nexus/nexus-ti.env       # NEXUS_ABUSECH_AUTH_KEY=...  NEXUS_VT_API_KEY=...
sudo systemctl restart nexus-ti
sudo server/deploy/setup-ti.sh --check-online   # downloads each feed once (temp file), 1 VirusTotal lookup (EICAR)
```
The script is idempotent and never overwrites an env file, never touches network, firewall or PostgreSQL users, and refuses to continue (setup and `--check`) if a TI key is found in the shared `/etc/nexus/nexus.env` (only `nexus-ti.service` loads `/etc/nexus/nexus-ti.env`, so `nexus-api` never holds the keys). Without keys nexus-ti already runs: lab indicators, Feodo (if reachable) and enrichment work; MalwareBazaar, URLhaus (keyless downloads answer 410 since 2026-10-21, so it uses the keyed v2 export) and VirusTotal wait for the keys. `python -m server.manage ti-check [--online]` is the same preflight (`[OK]`/`[WARN]`/`[FAIL]` per item, exit 1 on a failure; a VirusTotal 429 is a warning, since the key was accepted). A unit edited on the gateway is saved as `nexus-ti.service.bak` before the repo version is installed. `--db-url` applies only when `/etc/nexus/nexus.env` is created; later it prints a warning and the file wins. If the lab's NAT adapter is disconnected during a run, load the feeds before (they are kept 30 days); VirusTotal lookups queue in the database and run when the internet is back. Demo: run L1 and open the incident; the destination `192.168.20.10:8443` shows `lab-test`. For a hash hit, drop the EICAR test file into `/lab/bin/` and run it: its sha256 is in the lab file (`lab-test`), and with a VirusTotal key a `virustotal` row (malicious) appears beside it within about a minute.

Model bundle (R6): extract the reviewed `ids-rf-001` release into `/opt/nexus/models/ids-rf-001`, owned by root and read-only to the `nexus` user, then set `NEXUS_MODEL_DIR` and `NEXUS_MODEL_SHA256` (the digest published in `ml/reports/ids-rf-001.json`). The hash check cannot stop a file being swapped between hashing and loading, so the directory permissions are part of the protection.
