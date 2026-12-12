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
| `gen_cert.sh` | self-signed TLS cert into `lab/pki/` | admin CLI | R3 |
| `registry.py` | conntrack parser + `conntrack -E` loop | `nexus-registry` | R4 |
| `correlator.py` | `correlate()`, pending retry, `pin()` | `nexus-correlator` | R5 (Gate G1) |
| `model.py` | SHA-256-pinned model bundle loading (`NEXUS_MODEL_DIR`, `NEXUS_MODEL_SHA256`) | `nexus-flows` | R6 |
| `flows.py` | NFStream capture, flow ↔ connection link, direction from conntrack, scope, scoring, insert (network alerts + dedupe: V5b) | `nexus-flows` | R6 |
| `ti.py` | TI feeds, `enrich()`, VirusTotal cache | `nexus-ti` | R7 |
| `response.py` | gateway command worker, `nft` argv builder | `nexus-response` | R8 |
| `systemd/` | one unit per process (6) | | R9 |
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
**Existing database created before R6 V5c:** `init-db` adds the flow and alert indexes (`ix_gwflows_conn`, `ix_netalerts_conn`, `ix_netalerts_created`) to existing tables; run it once after pulling.

**Existing database created before R5:** `init-db` does not alter existing tables. Add the correlator's unique key once (fails if duplicate rows already exist; delete them first):
```sql
ALTER TABLE incident_correlations ADD CONSTRAINT uq_inccorr_item
  UNIQUE (endpoint_id, incident_id, incident_version, connection_id);
```
Rollback: `ALTER TABLE incident_correlations DROP CONSTRAINT uq_inccorr_item;`

Final `unmatched` rows say why in `note`: `NO_QUALIFYING_GATEWAY_RECORD` (only weak candidates, listed with scores in `candidates`), `NO_GATEWAY_RECORD` (no candidate and registry coverage known healthy), `REGISTRY_COVERAGE_UNKNOWN` (no candidate, coverage not known; always the case until the registry has a health marker). Clock offset convention: `offset_ms = endpoint_clock - server_clock`, applied as `server_time = endpoint_time - offset_ms` when `|offset_ms| > 250`.

Endpoints so far: `POST /api/v1/incidents`, `POST /api/v1/endpoints/{id}/heartbeat`, `GET /api/v1/incidents` (list, filters `status`/`endpoint_id`/`severity`, `limit` 1-500, `offset`) and `GET /api/v1/incidents/{id}` (both dashboard token). R6: `GET /api/v1/network/alerts` (newest first, `linked` true/false, `limit` 1-500, default 100; each alert carries its flow), `GET /api/v1/network/flows/{flow_id}` (FlowRecord or 404) and `GET /api/v1/stream` (server-sent events `incident.created`, `incident.updated`, `network_alert.created`; `data` is JSON `{type, id, payload_summary}`, a `: keep-alive` comment every 15 s, at most 10 open streams, 503 above). A browser `EventSource` cannot send a bearer header, so the dashboard opens the stream with its session cookie. Behind a reverse proxy, turn response buffering off for `/api/v1/stream`. The rest of `openapi.yaml` is TODO (R3b).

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

`test_registry.py` feeds synthetic `conntrack -E -o timestamp,extended` lines (TCP NEW/DESTROY of scenario L1, UDP, ICMP, IPv6, garbage) through the parser, checks each row validates as `GatewayConnection`, that NEW + DESTROY of L1 rebuild `gateway_connection_example.json` (except the id and `flow_ids`), and, with a test DB, the insert, NOTIFY, close, replay idempotency and port reuse.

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
export NEXUS_TLS_CERT=lab/pki/server.crt NEXUS_TLS_KEY=lab/pki/server.key   # from server/gen_cert.sh
uvicorn --factory server.api:create_app --host 0.0.0.0 --port 8443 \
  --ssl-certfile "$NEXUS_TLS_CERT" --ssl-keyfile "$NEXUS_TLS_KEY"
```
Then open `https://nexus-server:8443/ui/`. `/ui` serves `NEXUS_DASHBOARD_DIST` with history fallback (unknown paths without a file extension get `index.html`); it is not mounted when the variable is unset. Tests: `server/tests/test_auth.py`.

### With the dashboard (development)
Bashar's dashboard dev server (`dashboard/`, Vite) proxies `/api/v1/incidents*` to `127.0.0.1:8000` and adds `Authorization: Bearer $NEXUS_MOCK_TOKEN`. To point it at this gateway instead of the mock, run the API on port 8000 as above and give both sides the same value: `NEXUS_DASHBOARD_TOKEN` here, `NEXUS_MOCK_TOKEN` in the dashboard shell. Then post an incident with an endpoint token (for example `tools/post_manual_incident.py`). For the lab the browser uses the session cookie above instead; the dashboard changes this needs are listed in `STATUS.md`.

`test_model.py` builds a 3-tree throwaway bundle in `tmp_path` and checks that a wrong or malformed `NEXUS_MODEL_SHA256` is refused before `model.joblib` is unpickled, that a bundle with another feature order or `feature_version` is refused, that a set but invalid `NEXUS_MODEL_DIR` never falls back to `DummyClassifier`, and that the fixture flow scores to a schema-valid `MLPrediction`.

## Run in the lab
TODO (R9). Registry only, on the gateway: `NEXUS_DB_URL=... python -m server.registry` (needs `CAP_NET_ADMIN` for `conntrack -E`; runs `conntrack` with a fixed argument list and restarts it when it exits).

Flows (R6), one process per internal interface: `NEXUS_DB_URL=... python -m server.flows --interface ens-lin` (needs `CAP_NET_RAW`). Replay a capture instead: `--pcap file.pcap`. Turn GRO/LRO/GSO/TSO off on the capture interfaces first and check with `ethtool -k`, or packet sizes and bins are wrong. Run one process per internal interface: a routed connection is captured on both, and the copy on the connection's ingress interface is kept as primary (the other gets `duplicate_of`). A suspicious, routed, linked primary flow inserts one `network_alerts` row per connection and sends `NOTIFY nexus_alert` (payload `alert_id`); its `incident_id` comes from the correlator's matched row for that connection, now or when the correlator matches later. Unlinked suspicious flows raise no alert (counter `suspicious_unlinked`).

Model bundle (R6): extract the reviewed `ids-rf-001` release into `/opt/nexus/models/ids-rf-001`, owned by root and read-only to the `nexus` user, then set `NEXUS_MODEL_DIR` and `NEXUS_MODEL_SHA256` (the digest published in `ml/reports/ids-rf-001.json`). The hash check cannot stop a file being swapped between hashing and loading, so the directory permissions are part of the protection.
