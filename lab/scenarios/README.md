# Demonstration scenarios (all harmless, all inside the isolated lab)

Every scenario script writes a **ground-truth manifest** (`/lab/manifests/<scenario>-<timestamp>.json` or `C:\Lab\manifests\...`) containing: scenario id, start/end time, the PIDs and binaries it spawned (in order), the files it touched, and the connections it made (5-tuples as seen by the OS). The evaluation harness compares NEXUS incidents against these manifests.

| ID | Endpoint | Story | Expected rule | Expected network side | Response |
|---|---|---|---|---|---|
| L1 | Linux | `python3` starts one Bash process. Bash runs `cat` on the lab canary and then runs `curl` to POST a fixed marker to the Windows VM on `:8443`. | NX-LIN-001 | matched connection; flow likely **benign** by ML — shown anyway | manual terminate (denied: curl not allowlisted) — demonstrates the gate |
| L2 | Linux | `/lab/bin/beacon-sim` (`beacon_sim.py` built with Nuitka `--standalone`, see [L2 build and install](#l2-build-and-install)) connects to Windows VM `:9000` every 5 s | NX-LIN-003 | matched; ML verdict whatever it is | **automatic terminate** (allowlisted path; dry_run=false on the lab VM) |
| L3 | Linux | one process connects to 30 sequential ports on the Windows VM (a Python loop; no third-party tools) | NX-LIN-002 | 30 matched gateway connections; several flows may be flagged suspicious → standalone alerts linked to the incident | none |
| W1 | Windows | `cmd` → `powershell -ExecutionPolicy Bypass -File w1_stage.ps1` → writes `C:\Lab\staging\report.zip` → `Invoke-WebRequest` to Linux VM `:8080` | NX-WIN-001 | matched; gap `FILE_READ_NOT_OBSERVABLE_ON_WINDOWS` shown | manual terminate (denied) |
| W2 | Windows | `C:\Lab\bin\eicar.com` is **created** (Sysmon 11) and a copy of `C:\Lab\bin\lab-test.exe` (a renamed harmless console app) is executed | NX-WIN-002 (+ NX-ANY-001 on the EICAR hash if executed via a wrapper) | none required | **automatic terminate** |
| N1 | Network-only | Windows VM opens many connections to the Linux VM's closed ports from a script that NEXUS rules do not cover (temporarily disable NX-WIN-003) | none | ML standalone network alerts — proves the network path works without the host | manual gateway block of the source, then unblock |

Run order for the final demo: L1 (story), W1 (cross-OS parity + gaps), L2 (automatic response), N1 (network-only + gateway block), L3 (threshold rule + many matches). Keep W2 as backup.

Benign noise generator (`noise.sh` / `noise.ps1`): loops of `ls`/`dir`, `grep`/`Select-String`, file copies and deletes in a work folder (`noise.ps1`: `C:\Lab\noise`, or `-WorkDir $env:TEMP\nexus-noise` for extra lab realism), HTTP GETs to the other VM's web server, an occasional DNS lookup of `noise.nexus.test`, every 2–10 s, for the duration of an evaluation run. Expected: zero incidents.

`noise.ps1` (Windows PowerShell 5.1, unelevated, **not yet run on a real Windows machine**) writes `C:\Lab\manifests\NOISE-<start>.json` with `start_utc`, `end_utc`, `expected_incidents: 0` and counters, so `python -m ml.lab noise-run` can use it (inputs: see `ml/README.md`). It avoids `-ExecutionPolicy Bypass`, `-enc`, `C:\Lab\staging`, `C:\Lab\bin` and many-port connections so NX-WIN-001/002/003 stay quiet. Run: `Unblock-File C:\Lab\scenarios\noise.ps1; powershell -NoProfile -ExecutionPolicy RemoteSigned -File C:\Lab\scenarios\noise.ps1 -Minutes 60`.

`noise.sh` (Linux, bash 5 and GNU `date`, **not yet run in the lab**) writes the same NOISE manifest (same fields, names, order and UTC time format as `noise.ps1`) when it ends, also on Ctrl+C or SIGTERM (exit code 130 or 143). Like the Linux scenarios it writes a new private file (mode 0600) `NOISE-<start>-<random>.json` in `/lab/manifests` (created with mode 0700 if missing) and never overwrites an existing one. `root_binary` is the bash that runs the script; `work_dir` is `/tmp`; `counts` has the same keys as `noise.ps1`, with `dns` always 0 because the Linux script does no lookups. The counts are actions attempted; `http_ok` and `http_fail` come from curl's exit status. Run: `NEXUS_ENDPOINT_ID=linux-vm-01 ./noise.sh 60`. Options, all environment variables with the lab values as defaults:

| Variable | Default | Meaning |
|---|---|---|
| `NEXUS_TARGET` | `192.168.20.10` | web server of the other VM |
| `NEXUS_PORT` | `8443` | its port |
| `NEXUS_ENDPOINT_ID` | `linux-vm-01` | `endpoint_id` in the manifest (`a-z`, `0-9`, `-`) |
| `NEXUS_MANIFEST_DIR` | `/lab/manifests` | where the manifest is written; checked before the run starts |
| `NEXUS_WORK_DIR` | `/tmp` | folder for the small file copy and delete |
| `NEXUS_NOISE_SECONDS` | (minutes x 60) | run for this many seconds; for tests and development only |

Both scripts now stop at the requested time: a sleep is cut short at the end time, and `start_utc` and the end time come from the same instant. `end_utc - start_utc` is therefore the requested minutes plus at most the action in progress (a `curl` waits up to 3 s) and a few tens of milliseconds of shell overhead. A run of exactly 60 minutes can still be a few milliseconds over 3600 s; `ml.lab noise-run` accepts 1800 to 3615 s, so a 60-minute run is fine. `noise-run` counts every incident of that endpoint in the window, so use it only for noise-only runs, and detection must be running for the whole window or 0 incidents proves nothing. Offline test of `noise.sh` (a closed localhost port, no lab target): `PYTHONPATH=.:endpoint-linux python -m pytest -q endpoint-linux/tests/test_noise_scenario.py`. `noise.ps1` has not been run after this change.

## L1 on the isolated lab

On the Linux VM, create the dedicated canary in the existing
`/lab/protected/` directory. Use the ordinary lab Python 3.11 or 3.12
interpreter and an account that can read the canary and write to
`/lab/manifests`.

```bash
printf 'NEXUS L1 test canary\n' > /lab/protected/nexus-l1-canary.txt
python3 /lab/scenarios/l1_stage_and_send.py --isolated-lab
```

Start the approved HTTP receiver on the Windows lab VM before running L1.
It should accept `POST /upload` on `192.168.20.10:8443` and acknowledge
the literal text `NEXUS-L1-SYNTHETIC`. Curl sends that marker as its entire
body. Cat discards the canary bytes before Bash starts curl.

The private manifest records observed child PIDs and their spawning parent,
the root executable and parent PID, and UTC bounds for the read and request.
It records process start ticks where procfs supplies them. The connection
entry uses curl's actual local and remote socket values and HTTP status
when available.
The bounds bracket the observations. The Tetragon evidence supplies the
kernel event timestamps for the incident.

## L2 and L3

L2 makes three bounded connections to the dedicated lab receiver on port
9000, with five seconds between attempt starts under normal scheduling.
L3 makes one bounded attempt per planned receiver port. It uses the fixed
30-port lab workload and a nominal 200 ms cadence. Timeout and scheduling
delays can make the run longer than the gateway evaluation target.

The writers require an explicit `--isolated-lab` confirmation and bind
to the Linux lab VM source address. They accept no host or port overrides.
Run only on the approved isolated VMs after confirming the lab receiver
and routing. The scripts send no application payload and perform no
response action. The operator's flag and source bind cannot verify the
physical network topology.

The writers validate private manifests before publishing them in
`/lab/manifests`. Plans, attempts, and observed sockets are separate.
Refused, timed-out, and other unsuccessful operations are recorded as
outcomes. A successful connection records the socket fields that the OS
returned and omits missing fields. A socket setup failure stops the run
before recording an attempt. A handled interrupt publishes a partial run.
A process forcibly stopped before publication may leave no manifest. Live
L2 termination measurements will need an independent launcher or observer
that survives the process being measured.

For a later approved L2 lab run, deploy an executable whose native
process-start record shows `/lab/bin/beacon-sim` under `/lab/bin/`.
Running `beacon_sim.py` through Python can exercise the workload but
normally identifies the Python interpreter as the executable. The writer
records `/proc/self/exe`, and the evaluator uses that observation to check
identity. The executable build and the sensor observation were rehearsed on
2026-12-29 on Omar's own VM: a replayed Tetragon log, no gateway and no
response action. They have not yet been run in the lab. The writers leave
expected incident root unknown because Core can choose an ancestor of the
workload.

### L2 build and install

Build on a machine with `gcc` and network access for `pip`, from a clean
checkout of the repository. Set `REPO` to its absolute path and `VENV` once to
an absolute path outside the repository; every command below uses them. Nuitka
needs `patchelf` on `PATH`; the pip package installs it into the venv, so put
`$VENV/bin` on `PATH`. The rehearsal build used Nuitka 4.4.4, patchelf
0.19.3.0 and these versions:

```bash
REPO=/absolute/path/to/nexus
VENV=$HOME/nexus-l2-build/venv
python3.11 -m venv "$VENV"
"$VENV/bin/pip" install nuitka==4.4.4 patchelf==0.19.3.0 pydantic==2.14.4 \
  jsonschema==4.26.0 referencing==0.37.0 PyYAML==6.0.5
PATH=$VENV/bin:$PATH PYTHONPATH=$REPO:$REPO/endpoint-linux \
  "$VENV/bin/python" -m nuitka --standalone --output-filename=beacon-sim \
  --output-dir=$PWD/build --assume-yes-for-downloads \
  $REPO/lab/scenarios/beacon_sim.py
build/beacon_sim.dist/beacon-sim --help   # exit 0; without --isolated-lab: exit 2
tar -C build/beacon_sim.dist -czf beacon-sim-nuitka.tar.gz .
sha256sum beacon-sim-nuitka.tar.gz build/beacon_sim.dist/beacon-sim
```

The build took about 6 minutes. Install the **contents** of the `.dist`
folder into `/lab/bin` on linux-vm-01 (as root), so that `beacon-sim` sits
next to its `libpython3.11.so.1.0` and library folders, and record the
SHA-256 of the archive and of `/lab/bin/beacon-sim` with the run. First remove
any older beacon-sim build from `/lab/bin`, including a PyInstaller
`_internal` folder (check with `ls -la /lab/bin`). Without the two options
below, `tar` run as root gives `/lab/bin` and its files to the build user;
`/lab/bin` is the allowlisted path for the automatic response, so it must
stay owned by root.

```bash
tar --no-same-owner --no-overwrite-dir -C /lab/bin -xzf beacon-sim-nuitka.tar.gz
sha256sum /lab/bin/beacon-sim
```

The binary was only checked on its build host (x86_64); build it on the lab
VM's OS.

**Why not PyInstaller.** The PyInstaller `--onedir` build restarts itself
under the same PID, so Tetragon records two process instances. In the
rehearsal NX-LIN-003 still fired, but `nexus_eval compare` tied the manifest
to the first instance, while the second one made the connections, and
reported `MISSING_INCIDENT`. The Nuitka build makes one `execve` and no child
process (checked with `strace` on `--help`). Do not use `--onefile` either:
it is expected to run the program from a temporary folder, which would not
match `/lab/bin/` (not tested).

### Running L2 and L3

Start L3 with the venv's **real** Python file (`readlink -f`), with the
venv's `site-packages` on `PYTHONPATH`. Tetragon logs the path that was
executed, so a venv symlink would appear as the symlink, while the manifest
records the real file from `/proc/self/exe`; `compare` needs an exact match.
L3 needs this venv, with the same packages, on linux-vm-01; `REPO` and `VENV`
are absolute paths as in the build steps.

```bash
cd "$REPO"
PY=$(readlink -f "$VENV/bin/python")
SITE=$("$VENV/bin/python" -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])')
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=$REPO:$REPO/endpoint-linux:$SITE \
  "$PY" lab/scenarios/l3_many_ports.py --isolated-lab
```

Leave **at least 3 minutes** between runs, including failed ones. Core adds
a new detection to an open incident with the same root until 120 s after its
last match, and the runs share the parent shell, so runs within 120 s can
merge into one incident. In the rehearsal an L2 run's rule match came 115 s
after the match of a failed L3 run, and L2 became new versions of the L3
incident.

### Receiver for L2 and L3 (`tcp_receiver.py`)

Start this on windows-vm-01 (Python 3.11, standard library only) **before**
running L2 or L3. It binds only to `192.168.20.10`, ports `9000` and
`9100-9129`, and closes any connection that does not come from
`192.168.10.10`. Accepted connections are read up to 1024 bytes for at most
2 s and discarded. It sends nothing and writes no files. At most 16
connections are open at once and 500 are accepted per run. No option changes
an address or a port. If any of the 31 ports cannot be bound it closes the
others, names the port on stderr and exits 1. The `ready:` line is printed
only when all 31 ports are listening. It uses `SO_EXCLUSIVEADDRUSE` on
Windows. The summary at the end, also after Ctrl+C, lists per port the
connections accepted, rejected by source and dropped by a cap.

```powershell
python C:\Lab\scenarios\tcp_receiver.py --seconds 1800
```

`--seconds` is required (1 to 3600). 1800 s covers L2 plus three L3 runs with
3-minute gaps; otherwise restart the receiver for each run. Run L2 and L3 on
the Linux VM only after the `ready:` line appears, and check before each run
that all 31 ports are still listening. On windows-vm-01 this should print 31
(not tested on Windows):

```powershell
(Get-NetTCPConnection -State Listen -LocalAddress 192.168.20.10 | Where-Object { $_.LocalPort -eq 9000 -or ($_.LocalPort -ge 9100 -and $_.LocalPort -le 9129) } | Measure-Object).Count
```

Do not probe all 31 ports from linux-vm-01 in one loop: one process connecting
to 15 or more ports of one host within 10 s is what NX-LIN-002 detects.

A run is valid only if the receiver's summary shows `dropped_cap` 0 and
`rejected_source` 0 in the `total` row.

The receiver runs as `python.exe`, so expect it to show up in the Windows
agent's data on windows-vm-01; that is the receiver, not a scenario. This has
not been observed on windows-vm-01 yet. Stopping it with Ctrl+C has not been
checked on Windows yet.

Windows Firewall needs a temporary inbound rule. Run in an elevated
PowerShell on windows-vm-01, before starting the receiver:

```powershell
New-NetFirewallRule -DisplayName "NEXUS L2-L3 receiver (temporary)" `
  -Direction Inbound -Action Allow -Protocol TCP `
  -LocalAddress 192.168.20.10 -RemoteAddress 192.168.10.10 `
  -LocalPort 9000,9100-9129 -Profile Any
```

Create this allow rule **before** the first start of the receiver. If
Windows still shows a prompt about Python, do not click Allow (that opens
Python to every source) and do not click Cancel (that creates block rules,
which override our allow rule). Stop the receiver and check the rules first.

Before each run, check that there is no inbound block rule for Python:

```powershell
Get-NetFirewallRule -Direction Inbound -Action Block -Enabled True | Get-NetFirewallApplicationFilter | Where-Object Program -like '*python*'
```

It should print nothing. If it prints a rule, check that it is the one
Windows created for Python, then remove only that rule.

After the `ready:` line and before L2 or L3, check one port from linux-vm-01.
This adds one accepted connection to port 9000's count:

```bash
timeout 3 bash -c '</dev/tcp/192.168.20.10/9000' && echo open
```

These commands have not been tested on Windows.

Remove it as soon as the run is over, and check that it is gone:

```powershell
Remove-NetFirewallRule -DisplayName "NEXUS L2-L3 receiver (temporary)"
Get-NetFirewallRule -DisplayName "NEXUS L2-L3 receiver (temporary)" -ErrorAction SilentlyContinue
```

The receiver's loopback tests (see below) pass on Linux, and on Windows 11
(reported by Anas in his approval of #70). On 2026-12-29 it accepted all 3 L2
and all 30 L3 connections in the rehearsal on Omar's own Linux VM, with both
lab addresses on a dummy interface, so no traffic crossed a real network. It
has not yet been run on windows-vm-01 or over the lab network.

### Offline verification

Run the offline tests from the repository root after installing the shared
contracts, Core and test dependencies.

```sh
export PYTHONPATH=.:endpoint-linux:endpoint-core
python -m pytest -q endpoint-linux/tests/test_m8_scenarios.py endpoint-linux/tests/test_eval_m8.py
python -m pytest -q endpoint-linux/tests/test_tcp_receiver.py   # receiver, loopback only
```

The scenario tests replace the sockets and pacing with test doubles.
The evaluator tests use synthetic events through the shared detection
engine and A4a builder. The following test command retains example L2 and L3
incident inputs, manifests, and Markdown/JSON output in a temporary directory.

```sh
m8_examples=$(mktemp -d)
python -m pytest -q endpoint-linux/tests/test_eval_m8.py \
  -k test_a4a_incident_is_associated --basetemp "$m8_examples"
find "$m8_examples" -name report.md
```

The public CLI is described in the [evaluation README](../../endpoint-linux/nexus_eval/README.md).
Gateway matching, measured stress and response timing, and later context
appended by A4b require separate integration verification.

## W1 on the laptop (dev Sysmon profile)
Only for adapter development; evaluation numbers still come from the lab VM. After the verification matrix in `lab/sysmon/README.md` has passed:
1. Copy `w1_stage.ps1` to `C:\Lab\scenarios\` and put any harmless file in `C:\Lab\protected\`.
2. Start a receiver whose command line mentions the lab folder (so the dev profile logs it): `python -m http.server 8080 --bind <your LAN IP> --directory C:\Lab\receiver`. If Windows Firewall asks, prefer Cancel; allow only for the Private profile and only temporarily if the connection fails.
3. `$env:NEXUS_TARGET = '<your LAN IP>'` then `cmd /c powershell -ExecutionPolicy Bypass -File C:\Lab\scenarios\w1_stage.ps1`.

Use your LAN IP, not `127.0.0.1`: the dev profile excludes loopback and NX-WIN-001 ignores `127.0.0.0/8`. Use a port other than 80 or 443. Expect a medium-confidence incident with a `PARENT_NOT_OBSERVED` gap, because the parent of `cmd` (your terminal) was never logged by EID 1 and is a placeholder. The python receiver is a separate process and not part of the W1 incident.

Verified on the laptop on 2026-11-18 (record in `lab/sysmon/README.md` §3.3). Caution: on a Public Wi-Fi network with an existing inbound allow rule for `python.exe`, a receiver bound to your LAN IP is reachable by other devices on that network while it runs. Run W1 only on a trusted network, keep `C:\Lab\receiver` empty, stop the receiver as soon as the upload arrives, and prefer a receiver that accepts only your own IP and discards the upload (the stock `http.server` answers `501` to the POST, which the script ignores).
