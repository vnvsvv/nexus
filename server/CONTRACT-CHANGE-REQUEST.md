# Contract / doc change requests from server/ (Rakan → Anas)

## 2026-12-02: browser session layer for the dashboard (R3c)

Agreed on 2026-12-02: the browser dashboard never holds the shared bearer token; the gateway issues analyst sessions. The bearer contract in `contracts/openapi.yaml` is unchanged and the gateway does not need any contract change to work. These are documentation requests so the contract tells the truth.

1. **Document the session layer separately** (e.g. `contracts/browser-session.md`), from `server/README.md` "Dashboard login":
   - `POST /auth/login` `{username,password}` → 200 `{username, role, csrf_token, expires_utc}` + `Set-Cookie: __Host-nexus_session=…; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800`; every failure 401 `{"error":"invalid credentials"}`; 403 `csrf check failed` for an Origin not in `NEXUS_ALLOWED_ORIGINS`.
   - `POST /auth/logout` → 204; `GET /auth/session` → same body as login or 401.
   - Cookie-authenticated non-GET requests need `X-CSRF-Token` and an allowed `Origin`/`Referer`, else 403 `{"error":"csrf check failed"}`.
   - Roles `viewer` (read) and `responder` (pin, response). Wrong role → 403 `{"error":"forbidden"}`.
   - Idle 30 min, absolute 8 h, lockout 5 failures / 15 min (configurable on the gateway).
2. **`openapi.yaml` info text** says the dashboard token is "stored in the dashboard's local settings". Proposed: "dashboard token: server-side scripts and tools only; the browser dashboard uses the session layer (see browser-session.md)".
3. **Optional, for generated types and docs:** a `cookieAuth` security scheme (`type: apiKey, in: cookie, name: __Host-nexus_session`) listed as an alternative on the dashboard-tagged routes, and a shared `403 Forbidden` response (`{"error": "forbidden" | "csrf check failed"}`) on routes that change state.
4. **Audit identity:** no change needed. Manual actions use `ResponseCommand.requested_by = "user:<username>"`, which the schema already describes. The shared dashboard token records `user:dashboard-token`.
5. **§6 drift (FYI):** two new server-only tables, `analysts` and `analyst_sessions`, are not in `docs/02-CORRELATION.md` §6. Not contract objects; mention them in §6 or the architecture doc if you want the table list complete. `incident_correlations.pinned_by` is deferred to the pin route step.

## 2026-12-08: threat intel enrichment storage (R7)

No contract change is needed: the gateway fills `ServerBlock.enrichment` with the existing `Enrichment` model and serves `GET /ti/hashes` as `openapi.yaml` describes. Documentation requests only:

1. **§6 drift (FYI):** three new server-only tables, not contract objects: `incident_enrichment` (the `Enrichment` rows per incident version), `ti_enriched` (marks an incident version as enriched, so one with no indicators is not swept again) and `ti_state` (feed health and the `/ti/hashes` version). `ti_indicators` gets one extra column, `last_seen`, for the 30-day retention of the 48 h "recent" exports (`init-db` adds it to an existing database).
2. **`Enrichment.source` values** the gateway writes: `lab-indicators`, `malwarebazaar`, `feodotracker`, `urlhaus`, `virustotal`, and `local-ti` for "every local source was checked and none knows this hash" (verdict `unknown`, `detail.virustotal` = `queued` or `disabled`). The L1 fixture uses `malwarebazaar-offline` for that case; consider aligning the fixture or the docs.
3. **`ti_hashes_version`** in the heartbeat answer is the same string as the `/ti/hashes` ETag (without quotes): the first 16 hex of sha256 over the sorted list, `empty` for an empty list, `none` before nexus-ti has run. Agents can compare it and skip the download.
4. **abuse.ch authentication:** since 30 June 2025 abuse.ch requires a free Auth-Key; docs/04 §2.2 could mention it.

## 2026-12-14: response commands (R8, PRs #39-#42)

Answers from Anas's review of #39. The gateway works without these; they make the contract say what it does.

1. **New request schema** `contracts/schemas/response_command_request.schema.json` for the body of `POST /response/commands`: required `target_kind`, `action`, `params`, `dry_run`; optional `endpoint_id`, `incident_id` (used) and `command_id`, `requested_by`, `created_utc`, `status`; no other properties. With its pydantic model, a fixture and the generated TS types. The response stays `ResponseCommand`. Until then the gateway accepts a full `ResponseCommand` and overwrites `command_id`, `requested_by`, `created_utc`, `status`.
2. **openapi `POST /response/commands` responses:** document 400 (`schema validation failed`, `payload rejected`, `response command rejected`), 403 (`forbidden`, `csrf check failed`, dashboard token asking for a live command), 429 (rate limit, active-block cap) and 503 (deploy check: an analyst named `dashboard-token`).
3. **Optional description sentence** for `ResponseCommand.status`: a command still `queued` after 300 s becomes `expired` and is never run (gateway included); `delivered` is never redelivered; a late result for a delivered command is accepted.
4. **§6 drift (FYI):** server-only column `response_commands.analyst_id` (FK `analysts`, null for the dashboard token). Please list it in `docs/02-CORRELATION.md` §6.
5. **Semantics (docs/04 §3, no schema change):** `block_destination` and `block_connection` both add `{dst_ip . proto . dst_port}` to `nexus_block_dst`, so both block that destination for every source; `nexus_block_src` is unused in v1. `block_id` = the block's `command_id`, echoed in `ResponseResult.detail.block_id`.
