#!/usr/bin/env bash
# Set up nexus-ti (R7) on the gateway VM so that adding the two API keys is the last step.
# Safe to run again: it never overwrites an env file and never touches network, firewall,
# PostgreSQL users or other NEXUS units.
#
#   sudo server/deploy/setup-ti.sh                 # install, init DB, load lab file, start
#   sudo server/deploy/setup-ti.sh --check         # preflight only (no downloads)
#   sudo server/deploy/setup-ti.sh --check-online  # after adding keys: test feeds + VirusTotal
#
# Options: --db-url URL (default: the lab URL from the G1 runbook), --no-start.
# Paths: NEXUS_REPO (default /opt/nexus/repo), NEXUS_VENV (default /opt/nexus/venv).
# Prerequisites (lab/gateway/gateway-setup.sh + G1 runbook phase 2): PostgreSQL with user
# and database "nexus", the repo cloned to NEXUS_REPO, the venv with
# `pip install -e . -r server/requirements.txt`.
# Rollback: systemctl disable --now nexus-ti; rm /etc/systemd/system/nexus-ti.service
#           /etc/nexus/nexus-ti.env; systemctl daemon-reload (tables stay; they are harmless).
set -euo pipefail

REPO=${NEXUS_REPO:-/opt/nexus/repo}
VENV=${NEXUS_VENV:-/opt/nexus/venv}
DB_URL="postgresql+psycopg://nexus:nexus@localhost:5432/nexus"
MODE=setup
START=1
while [ $# -gt 0 ]; do
  case "$1" in
    --db-url) DB_URL="$2"; shift 2 ;;
    --no-start) START=0; shift ;;
    --check) MODE=check; shift ;;
    --check-online) MODE=online; shift ;;
    -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

ETC=/etc/nexus
SHARED_ENV=$ETC/nexus.env
TI_ENV=$ETC/nexus-ti.env
UNIT=/etc/systemd/system/nexus-ti.service
PY="$VENV/bin/python"

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run with sudo"
[ -f "$REPO/server/ti.py" ] || die "$REPO/server/ti.py not found (set NEXUS_REPO)"
[ -x "$PY" ] || die "$PY not found (set NEXUS_VENV)"

# Run a manage command as the nexus user with both env files loaded (in a subshell, so
# the keys never reach this script's own environment or the command line).
manage() {
  (
    cd "$REPO"
    set -a
    # shellcheck disable=SC1090
    . "$SHARED_ENV"
    # shellcheck disable=SC1090
    [ -f "$TI_ENV" ] && . "$TI_ENV"
    set +a
    runuser -u nexus -- "$PY" -m server.manage "$@"
  )
}

if [ "$MODE" != setup ]; then
  [ -f "$SHARED_ENV" ] || die "$SHARED_ENV missing: run setup first"
  if [ "$MODE" = online ]; then manage ti-check --online; else manage ti-check; fi
  exit $?
fi

say "1/7 system user 'nexus' (no login, no home)"
if id nexus >/dev/null 2>&1; then
  echo "exists"
else
  useradd --system --no-create-home --shell /usr/sbin/nologin nexus
  echo "created"
fi
runuser -u nexus -- test -r "$REPO/server/ti.py" \
  || die "user nexus cannot read $REPO (chmod -R o+rX $REPO $VENV)"
runuser -u nexus -- test -x "$PY" || die "user nexus cannot run $PY"

say "2/7 $ETC (root only)"
install -d -m 755 -o root -g root "$ETC"

say "3/7 $SHARED_ENV (shared by NEXUS units; never holds the TI keys)"
if [ -f "$SHARED_ENV" ]; then
  echo "exists, left as is"
else
  (umask 077; printf 'NEXUS_DB_URL=%s\nNEXUS_LOG_LEVEL=INFO\n' "$DB_URL" > "$SHARED_ENV")
  echo "created with NEXUS_DB_URL"
fi
chown root:root "$SHARED_ENV"; chmod 600 "$SHARED_ENV"
if grep -Eq '^(NEXUS_ABUSECH_AUTH_KEY|NEXUS_VT_API_KEY)=.+' "$SHARED_ENV"; then
  die "$SHARED_ENV contains a TI key; move it to $TI_ENV (only nexus-ti may load it)"
fi

say "4/7 $TI_ENV (keys go here LAST)"
if [ -f "$TI_ENV" ]; then
  echo "exists, left as is"
else
  (umask 077; cat > "$TI_ENV" <<'ENV'
# nexus-ti only (loaded by nexus-ti.service, no other unit). root:root, mode 600.
# LAST STEP: paste the two keys, then: sudo systemctl restart nexus-ti
#            and: sudo server/deploy/setup-ti.sh --check-online
# abuse.ch Auth-Key: https://auth.abuse.ch (login, Optional API Keys, Generate)
NEXUS_ABUSECH_AUTH_KEY=
# VirusTotal API key: virustotal.com, your profile, API key
NEXUS_VT_API_KEY=
# Defaults (see server/.env.example): 6 h refresh, 30-day retention, recent export.
#NEXUS_TI_REFRESH_HOURS=6
#NEXUS_TI_RETENTION_DAYS=30
ENV
  )
  echo "created with empty keys"
fi
chown root:root "$TI_ENV"; chmod 600 "$TI_ENV"

say "5/7 database: init-db (creates/upgrades tables, idempotent) + lab indicators"
manage init-db
manage ti-import lab-indicators "$REPO/lab/ti/lab-indicators.csv"

say "6/7 systemd unit $UNIT"
sed -e "s|/opt/nexus/repo|$REPO|g" -e "s|/opt/nexus/venv|$VENV|g" \
  "$REPO/server/systemd/nexus-ti.service" > "$UNIT.tmp"
install -m 644 -o root -g root "$UNIT.tmp" "$UNIT" && rm -f "$UNIT.tmp"
systemctl daemon-reload
systemctl enable nexus-ti >/dev/null
if [ "$START" -eq 1 ]; then
  systemctl restart nexus-ti
  sleep 3
  systemctl is-active --quiet nexus-ti \
    || { journalctl -u nexus-ti -n 30 --no-pager; die "nexus-ti did not start"; }
  echo "nexus-ti is running"
else
  echo "enabled, not started (--no-start)"
fi

say "7/7 preflight"
manage ti-check || true

cat <<EOT

Done. nexus-ti is installed and enriching incidents with the lab indicators.
Last step (keys):
  1. sudo nano $TI_ENV        # paste NEXUS_ABUSECH_AUTH_KEY and NEXUS_VT_API_KEY
  2. sudo systemctl restart nexus-ti
  3. sudo $0 --check-online   # downloads each feed once, 1 VirusTotal lookup (EICAR)
Logs: journalctl -u nexus-ti -f      Status: sudo $0 --check
EOT
