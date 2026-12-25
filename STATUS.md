# STATUS (edit every Friday; one line per deliverable: ✅ done · 🟡 in progress · 🔴 blocked + blocker)

## Anas — contracts / endpoint-core / endpoint-windows
- 🟡 contracts frozen (I0)
- ✅ Sysmon dev profile `VALIDATED 2026-11-18` on the Windows 11 laptop (Sysmon 15.22; matrix P1–P4, N2–N5, H passed). Open: N1 browser check only partial, reboot persistence untested, cross-host `Initiated=false` direction (O1) unverified; see `lab/sysmon/README.md` §3.3
- 🟡 Sysmon lab-VM profile `nexus-sysmon.xml` still `UNVALIDATED`: load it on `windows-vm-01` and run the lab checks in `docs/08-LAB-SETUP.md` §5, then replace `UNVALIDATED` with `VALIDATED YYYY-MM-DD` in its header
- 🟡 `lab/scenarios/noise.ps1` written, **not yet run on Windows**
- 🟡 Windows Sysmon adapter and agent (`endpoint-windows/`): tested with synthetic Sysmon XML only. Open: real Sysmon events, `windows-vm-01`, W1 against the real gateway
## Omar — endpoint-linux / lab / eval harness
- 🟡 lab VMs
- 🟡 WP1 adapter verified with exec, exit, file permission and IPv4 loopback captures. Sanitized replays are in `endpoint-linux/tests/data/`. Routed TCP and live reader recovery remain unverified.
- 🟡 M7 recorder harness (`endpoint-linux/tools/recorder_harness.py`): offline replay through real Core, merged to main in PR #38 (merge commit `ca1bd24`), reviewed and approved by Anas at `422471b`; tests use synthetic events only; no lab or official run yet
## Rakan — server
- ✅ Gate G1 passed 2026-12-17 (accepted by Anas with Omar's review, raw files saved): real L1 run on the lab, `matched`, score 2.352 (T = 5 s, host/gateway gap 0.742 s), lag 0.15 s; Tetragon, curl manifest and conntrack agree on `192.168.10.10:46740 → 192.168.20.10:8443` (ens34, linux-vm-01); view schema check 0 errors. Stated limits: host events from replaying a copy of the real Tetragon log after the run, incident submitted manually with `post_manual_incident.py`, receiver was receiver-vm (not Windows), no receiver console line or session recording. Before the next lab run: rotate the linux-vm-01 token; linux-vm-01 chrony to 192.168.10.1.
- 🟡 gateway bootstrap: lab gateway built by hand (gateway-setup.sh, processes in terminals); systemd units and deploy steps still to do
## Bashar — ml / dashboard
- 🟡 dataset study
## Requests to other members
- (name) → (name): ...
- Rakan → Bashar: dashboard login (decided 2026-12-02: session cookie for the browser, bearer contract unchanged; gateway side in `server/README.md` "Dashboard login"). The SPA needs to: (a) call `GET /auth/session` on load and show a login form on 401; (b) `POST /auth/login` `{username,password}` same-origin, keep `csrf_token` from the response in memory; (c) send `X-CSRF-Token` on every non-GET request (pin, response) and `POST /auth/logout`; (d) go back to the login form on any 401 from `/api/v1`; (e) in dev, proxy `/auth` and `/api/v1` to the real gateway over HTTPS without injecting a token, and add the dev origin to `NEXUS_ALLOWED_ORIGINS` on dev machines only. Show `role` so `viewer` accounts do not see response buttons (the gateway enforces it anyway).
- Rakan → Anas: document the browser session layer next to `openapi.yaml`; details in `server/CONTRACT-CHANGE-REQUEST.md`.
- Rakan → Anas: `IncidentSummary.title` is required in `openapi.yaml` but `Incident.title` is optional. The gateway falls back to `incident_id` as the title; make one of them match?
