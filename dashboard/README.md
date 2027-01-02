# NEXUS incident dashboard

## Interactive dashboard demo

After installing dependencies with `npm ci` in `dashboard/`, run `npm run demo` and open [Network alerts](http://127.0.0.1:5178/network). The loopback server uses the Linux L1 example with synthetic alerts, model outputs, incidents and command outcomes. It runs without the gateway proxy or credentials. All examples, including rows labelled Live, are simulations. Commands stay in memory until restart. Never use this data as lab evidence.

1. Expand the first alert, inspect the raw score and threshold, and preview a destination block. Confirm a dry run and compare its ID with the newest entry under Response history. No traffic changes.
2. Follow the linked incident. Inspect the graph and timeline, then export the full incident view as JSON. Keep real exports private because they contain endpoint evidence.
3. Filter incidents by endpoint, severity, status and technique. Search for an absent value and clear the filters.

## Endpoint monitoring and guided review

Open `/endpoints` (production `/ui/endpoints`). Gateway totals use the mock server's numeric keys from `GET /stats`. Model version and server time come from `GET /health`. The inventory reads `GET /endpoints`. Refresh requests a new snapshot. A missing route affects its own panel only. Missing counters stay unknown and a last reported sensor state does not establish continuous detection. Events per minute shows **Not reported** for every endpoint. The agents and gateway do not currently supply this reading through the inventory API.

The interactive demo supplies synthetic monitoring data. In fixture mode, use the shared mock server and an example heartbeat. For gateway verification, compare each read with its authenticated API response, including a zero offset, a missing mode and an unavailable route. The server on main at be7d791 still lacks the three monitoring routes.

Open the Linux L1 incident and choose Start walkthrough, or append `?walkthrough=1` to its detail URL. Step through graph, correlation, model verdict, intelligence and response. The tour changes no evidence and submits no commands. Technique labels are loaded at build time from the shared ATT&CK mapping. Screenshots with demo or fixture data are UI illustrations only.

## Data shown in the workspace

Incident search covers up to five pages of 500 records. Network alerts and response history each show up to 500 recent records, the maximum available from those gateway routes. The page flags these limits. Filters act on loaded rows. Summary counts cover the loaded sample, and alert volume covers the 24 hourly UTC buckets ending with the newest timed alert. The ML score is a raw model output, not a calibrated probability.

Only responders can request a dry run from a TCP or UDP IPv4 alert with a valid destination port. A destination block applies across all sources. The preview shows the exact request and the receipt shows the server's command ID and mode. History distinguishes delivery from execution and displays the result and timestamp when reported.

## Threat intelligence

Open the Linux L1 incident in fixture mode. Check that the IP and port carry a synthetic lab label and that the hash verdict is unknown. Sources sharing an indicator stay separate under its value. Empty enrichment means no results were reported.

## Local fixture

From the repository root, start the mock API in the Python tools environment. The mock CLI listens on all interfaces, so use a local development machine with appropriate network restrictions.

    python tools/mock_server.py --port 8000 --token devtoken

In a second PowerShell terminal, from dashboard/, run:

    $env:NEXUS_MOCK_TOKEN = "devtoken"
    npm ci
    npm run dev

Open the printed loopback address and select the fixture incident. The browser requests the incident list and detail from the same origin. The Vite development proxy attaches the explicitly configured mock token to incident, alert and response history GET requests and pin POST requests to the local fixture API. Without the mock token the dashboard uses browser sessions. Use only the disposable mock credential here.

## Live updates

On a session-backed gateway the header shows stream status. Check a second tab while an incident changes. The incident list refreshes on named incident, alert and response events. A detail page ignores other incident IDs. Updates within 250 ms share a refresh. Disconnect and reconnect to verify the page catches up. A stream failure checks the analyst session before returning to sign-in. The fixture server needs no stream.

## Gateway deployment

Run `npm ci` and `npm run build`, then point the gateway's `NEXUS_DASHBOARD_DIST` at `dashboard/dist`. Add the gateway's HTTPS origin to `NEXUS_ALLOWED_ORIGINS` and open `/ui/`. The gateway serves the SPA and handles its session cookie. The dashboard checks the session before loading incident data, keeps the CSRF token in memory, and returns to sign-in at the advertised absolute expiry or when the gateway rejects a protected request with a 401 (including idle expiry or revocation).

For local integration development, set `NEXUS_GATEWAY_URL` to the HTTPS gateway origin and run `npm run dev` with the mock token unset. Add the exact loopback Vite origin to the development gateway's `NEXUS_ALLOWED_ORIGINS` and trust the gateway's certificate (for example with `NODE_EXTRA_CA_CERTS` set before starting Vite). The proxy forwards `/auth` and `/api/v1` to that gateway and leaves the browser's Origin intact.

### Verify against a test gateway

1. Sign in as a viewer, open an ambiguous incident, and confirm candidates are visible. A viewer should have no Pin form. Confirm reload restores the session and the incident route.
2. Sign out, then sign in as a responder. On a disposable ambiguous incident, choose a candidate, enter an analyst note, and pin it. Check that the subsequent incident read shows the chosen gateway record and inferred correlation.
3. With a responder session, confirm the gateway rejects a pin request missing the CSRF header. With a viewer session and a valid CSRF header, confirm it rejects the same pin.
4. Check that sign-out revokes the session. With reduced timeouts on a test gateway, check absolute expiry while the page is open and idle expiry on the next protected request.

### Response checks in the lab

Viewers and the fixture UI see history only. With a test responder, open a process or destination preview, inspect the exact JSON, and cancel with Escape. Only a confirmed dry run submits a command. Both block actions simulate a destination-wide block across sources. Use the block command ID for an unblock preview. Verify the gateway receipt and history separately. Check history before retrying a lost request.

## Checks

Run `npm run gen:types` after contract changes. `npm run typecheck` runs strict TypeScript checks, `npm test` checks sessions, events, responses, enrichment, navigation data, filters and exports, and `npm run build` builds the production assets.
