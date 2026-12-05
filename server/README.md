# server/ — NEXUS gateway server (owner: Rakan)

Spec: `prompts/RAKAN-gateway-server.md`, `docs/02-CORRELATION.md` §5–6, `contracts/openapi.yaml`.

This is the skeleton only. Every module states its job and its roadmap step; none is implemented yet.

## Layout

| File | Job | Process | Roadmap |
|---|---|---|---|
| `config.py` | env vars + JSON-lines logging | all | R2 |
| `db.py` | 11 tables (SQLAlchemy Core), indexes, `create_all` | all | R2 |
| `manage.py` | `init-db`, `gen-token` | admin CLI | R2, R3 |
| `api.py` | FastAPI for `openapi.yaml`, auth, SSE, incident view | `nexus-api` | R3 |
| `gen_cert.sh` | self-signed TLS cert into `lab/pki/` | admin CLI | R3 |
| `registry.py` | conntrack parser + `conntrack -E` loop | `nexus-registry` | R4 |
| `correlator.py` | `correlate()`, pending retry, `pin()` | `nexus-correlator` | R5 (Gate G1) |
| `flows.py` | NFStream, ML, flow linking, network alerts | `nexus-flows` | R6 |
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
**Existing database created before R5:** `init-db` does not alter existing tables. Add the correlator's unique key once (fails if duplicate rows already exist; delete them first):
```sql
ALTER TABLE incident_correlations ADD CONSTRAINT uq_inccorr_item
  UNIQUE (endpoint_id, incident_id, incident_version, connection_id);
```
Rollback: `ALTER TABLE incident_correlations DROP CONSTRAINT uq_inccorr_item;`

Endpoints so far: `POST /api/v1/incidents`, `POST /api/v1/endpoints/{id}/heartbeat`, `GET /api/v1/incidents` (list, filters `status`/`endpoint_id`/`severity`, `limit` 1-500, `offset`) and `GET /api/v1/incidents/{id}` (both dashboard token). The rest of `openapi.yaml` is TODO (R3b).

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

## Run against mock server
TODO (R3+).

### With the dashboard (development)
Bashar's dashboard dev server (`dashboard/`, Vite) proxies `/api/v1/incidents*` to `127.0.0.1:8000` and adds `Authorization: Bearer $NEXUS_MOCK_TOKEN`. To point it at this gateway instead of the mock, run the API on port 8000 as above and give both sides the same value: `NEXUS_DASHBOARD_TOKEN` here, `NEXUS_MOCK_TOKEN` in the dashboard shell. Then post an incident with an endpoint token (for example `tools/post_manual_incident.py`). Lab authentication for the dashboard (bearer token vs session cookie) is still open; see `STATUS.md`.

## Run in the lab
TODO (R9).
