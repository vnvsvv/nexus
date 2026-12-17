# NEXUS Windows endpoint

Reads Sysmon events, detects with `nexus_endpoint_core` and sends incidents to the gateway.

| File | Purpose |
|---|---|
| `windows_event_log.py` | Live reader of one event log channel (`wevtapi.dll` through ctypes, no extra package) |
| `windows_adapter.py` | Sysmon XML to `HostEvent` (EID 1, 3, 5, 11, 22, 26; 23 is tolerated) |
| `main.py` | Runs the core agent on the live log or on saved XML |

> **Status.** Tested with **synthetic** Sysmon XML and, for the reader, with the Application log of a Windows 11 laptop.
> **No real Sysmon event, VM or gateway has been used yet.** The agent takes no response action.

## Run in the lab (`windows-vm-01`)

First prepare the VM with `docs/08-LAB-SETUP.md` §3 and `lab/sysmon/README.md` §4 (lab profile, hosts entry, time).
The laptop uses the **dev** profile and the VM the **lab** profile, never the reverse. The commands below assume the
repository in `C:\nexus` and an **elevated** PowerShell. Only the first block needs internet access.

```powershell
cd C:\nexus
py -3.11 -m venv C:\nexus-venv
C:\nexus-venv\Scripts\python -m pip install -e . -e .\endpoint-core
```

On the gateway, create the token with `python -m server.manage gen-token windows-vm-01 --os windows`. Do not send it in a
chat or a screenshot. Copy the gateway's certificate (`server.crt`, never `server.key`) to the VM, then:

```powershell
New-Item -ItemType Directory -Force C:\ProgramData\nexus | Out-Null
icacls C:\ProgramData\nexus /inheritance:r /grant:r "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-18:(OI)(CI)F"
Copy-Item endpoint-windows\.env.example C:\ProgramData\nexus\agent.env
Copy-Item <path>\server.crt C:\ProgramData\nexus\nexus-server.crt
Set-Content C:\ProgramData\nexus\endpoint.token -Encoding ascii -Value (Read-Host "Endpoint token")
wevtutil sl Microsoft-Windows-Sysmon/Operational /ms:268435456
```

`icacls` leaves the folder to administrators and the system only. Check before starting:

```powershell
w32tm /stripchart /computer:192.168.20.1 /samples:3 /dataonly       # offsets in milliseconds, not seconds
curl.exe -s --ssl-no-revoke --cacert C:\ProgramData\nexus\nexus-server.crt -o NUL -w "%{http_code}" https://nexus-server:8443/api/v1/incidents    # 401
```

Start the agent and leave the window open. Stop it with Ctrl+C.

```powershell
C:\nexus-venv\Scripts\python endpoint-windows\main.py --env-file C:\ProgramData\nexus\agent.env
```

Start the receiver on `linux-vm-01` (`python3 -m http.server 8080`; its 501 answer to the upload is expected), then run W1
from a **new, ordinary** command window opened after the agent started:

```powershell
cmd /c powershell -ExecutionPolicy Bypass -File C:\Lab\scenarios\w1_stage.ps1
```

Expected: one incident for `NX-WIN-001` with `cmd.exe` and `powershell.exe`, the file `report.zip`, the connection to
192.168.10.10:8080 and the gap `FILE_READ_NOT_OBSERVABLE_ON_WINDOWS`. The process that opened the command window also
appears when the agent saw it start, and is otherwise a `PARENT_NOT_OBSERVED` gap.

## Capture and replay

```powershell
# live events to a new file, no detection, no server (elevated); command lines are left out by default
python endpoint-windows\main.py --jsonl-out events.jsonl
# saved XML (one event per file, exported as in lab/sysmon/SAMPLE-COLLECTION.md) through the agent to the server
python endpoint-windows\main.py --replay-xml DIR --env-file C:\ProgramData\nexus\agent.env
```

A replay delivers its incidents, closes them and exits. Every event carries `attributes.replayed: true`; **say "replay"
wherever such an incident is shown.** The agent reports the sensor as `down` during a replay because nothing is watched
live. Replayed incidents match only gateway records from the time of the recording. Stop the live agent first: both use
the same store. Replaying twice creates a second incident.

## Run against the mock server

Start `python tools/mock_server.py --port 8000`, then use an env file with `NEXUS_SERVER_URL=http://127.0.0.1:8000/api/v1`,
`NEXUS_ALLOW_INSECURE_HTTP=1`, `NEXUS_ENDPOINT_TOKEN=devtoken`, and your own `NEXUS_STORE_PATH` and `NEXUS_RULES_DIR`:

```powershell
python endpoint-windows\main.py --replay-xml endpoint-windows\tests\samples --env-file mock.env
```

## Test with fixtures

```powershell
pytest endpoint-windows/tests
python tools/check_samples.py
```

## Behaviour to know

- **Restart.** Reading starts at new events. A restarted agent never reports old activity again; what happened while it was
  stopped is not seen.
- **Identity.** `ProcessGuid` is the identity. An event without one is attributed by PID only if the executable and start
  time agree, and is marked `pid_start_time`; otherwise it is rejected and counted.
- **Parents.** Only EID 1 names a parent. Nothing is guessed from a process list.
- **Inbound connections** (`Initiated=false`) keep Sysmon's source and destination as written; which one is local is open
  question O1 in `lab/sysmon/README.md`.
- **Losses** appear in the telemetry line under `data_loss.runtime`: `records_rejected`, `records_missed` (jumps in the
  log's own numbering) and `sensor_errors` (Sysmon EID 255). The heartbeat does not carry them.
- **Sensor status.** If reading the log fails, the heartbeat says `down` until the agent is restarted. If the Sysmon
  service stops while the log stays readable, the agent does **not** notice.
- **Logs** are JSON lines with reasons and counts, never event content.

`TODO(stretch)`: Windows service, resuming from a bookmark, response actions (A6).
