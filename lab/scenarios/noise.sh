#!/usr/bin/env bash
# Benign noise generator for false-positive measurement (Linux). Run for N minutes: ./noise.sh 60
# Expected NEXUS outcome: zero incidents. Every incident raised during a noise-only run is a false positive.
#
# When it ends (time up, Ctrl+C or SIGTERM) it writes a NOISE manifest with the same fields as noise.ps1 to
# $NEXUS_MANIFEST_DIR (default /lab/manifests), so `nexus-eval noise --window START END` can use it.
# No sleep goes past the end time. Options (environment variables; the defaults are the lab values):
#   NEXUS_TARGET        web server of the other VM          (default 192.168.20.10)
#   NEXUS_PORT          its port                            (default 8443)
#   NEXUS_ENDPOINT_ID   endpoint id in the manifest         (default linux-vm-01)
#   NEXUS_MANIFEST_DIR  where the manifest is written       (default /lab/manifests)
#   NEXUS_WORK_DIR      folder for the small copy/delete    (default /tmp)
#   NEXUS_NOISE_SECONDS run for this many seconds instead of N minutes (tests and development only)
MIN=${1:-30}; TARGET=${NEXUS_TARGET:-192.168.20.10}; PORT=${NEXUS_PORT:-8443}
ENDPOINT_ID=${NEXUS_ENDPOINT_ID:-linux-vm-01}
MAN_DIR=${NEXUS_MANIFEST_DIR:-/lab/manifests}
WORK_DIR=${NEXUS_WORK_DIR:-/tmp}
TARGET_URL="http://${TARGET}:${PORT}/"

die() { echo "noise.sh: $*" >&2; exit 2; }
[[ $MIN =~ ^[0-9]+$ && $MIN -ge 1 ]] || die "minutes must be a whole number >= 1"
DURATION=$((MIN * 60))
if [ -n "${NEXUS_NOISE_SECONDS:-}" ]; then
  [[ $NEXUS_NOISE_SECONDS =~ ^[0-9]+$ && $NEXUS_NOISE_SECONDS -ge 1 ]] || die "NEXUS_NOISE_SECONDS must be a whole number >= 1"
  DURATION=$NEXUS_NOISE_SECONDS
fi
[[ $PORT =~ ^[0-9]+$ ]] || die "NEXUS_PORT must be a number"
[[ $ENDPOINT_ID =~ ^[a-z0-9-]+$ ]] || die "NEXUS_ENDPOINT_ID may contain only a-z, 0-9 and -"
[[ $WORK_DIR =~ ^[A-Za-z0-9_./-]+$ ]] || die "NEXUS_WORK_DIR may contain only letters, digits and _ . / -"
# Fail now, not after an hour, if the manifest cannot be written.
mkdir -p -m 700 "$MAN_DIR" 2>/dev/null && [ -d "$MAN_DIR" ] && [ -w "$MAN_DIR" ] || { echo "noise.sh: cannot write to $MAN_DIR" >&2; exit 1; }
mkdir -p "$WORK_DIR" || exit 1

now_us() { local t=$EPOCHREALTIME; echo "${t/[.,]/}"; }   # microseconds since the epoch (the separator depends on the locale)
utc() { date -u -d "@$(($1 / 1000000)).$(printf '%06d' $(($1 % 1000000)))" +%Y-%m-%dT%H:%M:%S.%3NZ; }

start_us=$(now_us); START_UTC=$(utc "$start_us")
end_us=$((start_us + DURATION * 1000000))   # the same instant as start_utc, so the end is exactly the requested time later
ROOT_BINARY=$(readlink "/proc/$$/exe")
iterations=0; cmd=0; python=0; curl=0; file_copy=0; file_delete=0; dns=0; http_ok=0; http_fail=0   # dns stays 0: this script does no lookups

write_manifest() {
  python3 - "$ENDPOINT_ID" "$START_UTC" "$1" "$$" "$ROOT_BINARY" "$TARGET_URL" "$WORK_DIR" "$MAN_DIR" \
    "$iterations" "$cmd" "$python" "$curl" "$file_copy" "$file_delete" "$dns" "$http_ok" "$http_fail" <<'PY'
import json
import sys
from pathlib import Path
from tempfile import NamedTemporaryFile

endpoint, start, end, pid, binary, target, work_dir, man_dir, *values = sys.argv[1:]
names = ["iterations", "cmd", "python", "curl", "file_copy", "file_delete", "dns", "http_ok", "http_fail"]
manifest = {  # same fields, names and order as noise.ps1
    "scenario": "NOISE",
    "endpoint_id": endpoint,
    "start_utc": start,
    "end_utc": end,
    "root_pid": int(pid),
    "root_binary": binary,
    "expected_incidents": 0,
    "target": target,
    "work_dir": work_dir,
    "counts": dict(zip(names, map(int, values))),
}
directory = Path(man_dir)
directory.mkdir(mode=0o700, parents=True, exist_ok=True)
# Like l1_stage_and_send.py: a new private file (mode 0600), never an existing one overwritten.
with NamedTemporaryFile(
    mode="w", encoding="utf-8", dir=directory, prefix=f"NOISE-{start.replace(':', '')}-", suffix=".json", delete=False
) as output:
    json.dump(manifest, output, indent=2)
    output.write("\n")
print(f"manifest: {output.name}")
PY
}

finish() {
  local rc=$?
  trap - EXIT
  write_manifest "$(utc "$(now_us)")" || rc=1
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT    # Ctrl+C: stop early, the EXIT trap still writes the manifest
trap 'exit 143' TERM

echo "noise: ${DURATION} s, target ${TARGET_URL}, workdir ${WORK_DIR} (Ctrl+C stops early; the manifest is still written)"
while [ "$(now_us)" -lt "$end_us" ]; do
  iterations=$((iterations + 1))
  ls -la /usr/share >/dev/null
  grep -r "nexus" /etc/hostname >/dev/null 2>&1
  cp /etc/hostname "$WORK_DIR/noise-$RANDOM" && rm -f "$WORK_DIR"/noise-*
  file_copy=$((file_copy + 1)); file_delete=$((file_delete + 1))
  python3 -c "import json; print(json.dumps({'ok':1}))" >/dev/null; python=$((python + 1))
  if curl -s -m 3 -o /dev/null "$TARGET_URL"; then http_ok=$((http_ok + 1)); else http_fail=$((http_fail + 1)); fi
  curl=$((curl + 1))
  bash -c "echo benign > $WORK_DIR/.n && cat $WORK_DIR/.n" >/dev/null; cmd=$((cmd + 1))
  # sleep 2-9 s as before, but never past the end time
  remaining_us=$((end_us - $(now_us)))
  [ "$remaining_us" -gt 0 ] || break
  delay_us=$(((2 + RANDOM % 8) * 1000000))
  [ "$delay_us" -le "$remaining_us" ] || delay_us=$remaining_us
  sleep "$(printf '%d.%06d' $((delay_us / 1000000)) $((delay_us % 1000000)))"
done
