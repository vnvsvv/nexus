#!/usr/bin/env bash
# Set up nexus-ti (R7) on the gateway VM so that adding the two API keys is the last step.
# Safe to run again: it never overwrites an env file and never touches network, firewall,
# PostgreSQL users or other NEXUS units.
#
#   sudo server/deploy/setup-ti.sh                 # install, init DB, load lab file, start
#   sudo server/deploy/setup-ti.sh --check         # preflight only (no downloads)
#   sudo server/deploy/setup-ti.sh --check-online  # after adding keys: test feeds + VirusTotal
#
# Options: --db-url URL (used only when /etc/nexus/nexus.env does not exist yet; default:
#          the lab URL postgresql+psycopg://nexus:nexus@localhost:5432/nexus), --no-start.
# Paths:   NEXUS_REPO (default /opt/nexus/repo), NEXUS_VENV (default /opt/nexus/venv).
#          Not under /home or /root: the unit runs with ProtectHome=true.
# Prerequisites: see server/README.md "Run in the lab" (PostgreSQL user and database
#          "nexus", repo cloned to NEXUS_REPO, venv with the server requirements).
# Re-runs re-apply owner and mode on /etc/nexus and the env files and reinstall the unit
# from the repo (a locally edited unit is kept as nexus-ti.service.bak).
# Rollback: systemctl disable --now nexus-ti; rm /etc/systemd/system/nexus-ti.service
#           /etc/nexus/nexus-ti.env; systemctl daemon-reload (tables stay; they are harmless).
set -euo pipefail

ETC=/etc/nexus
SHARED_ENV=$ETC/nexus.env
TI_ENV=$ETC/nexus-ti.env
UNIT=/etc/systemd/system/nexus-ti.service
KEY_RE='^[[:space:]]*(export[[:space:]]+)?(NEXUS_ABUSECH_AUTH_KEY|NEXUS_VT_API_KEY)[[:space:]]*=[[:space:]]*[^[:space:]]'

say() { printf '\n==> %s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# Read KEY=VALUE lines literally, like systemd's EnvironmentFile: no shell expansion, no
# command execution ($, ;, & and backticks are plain characters). Blank lines and #
# comments are skipped, a leading "export " is allowed, one pair of surrounding quotes is
# removed.
load_env() {
  local line key val
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#"${line%%[![:space:]]*}"}"
    case "$line" in '' | '#'*) continue ;; esac
    case "$line" in export[[:space:]]*) line="${line#export}"; line="${line#"${line%%[![:space:]]*}"}" ;; esac
    case "$line" in *=*) ;; *) continue ;; esac
    key="${line%%=*}"
    val="${line#*=}"
    key="${key%"${key##*[![:space:]]}"}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    if [ "${#val}" -ge 2 ]; then
      case "$val" in
        \"*\") val="${val:1:${#val}-2}" ;;
        \'*\') val="${val:1:${#val}-2}" ;;
      esac
    fi
    export "$key=$val"
  done < "$1"
}

# Run a manage command as the nexus user with both env files loaded (in a subshell, so
# the keys never reach this script's own environment or the command line).
manage() {
  (
    cd "$REPO"
    load_env "$SHARED_ENV"
    if [ -f "$TI_ENV" ]; then load_env "$TI_ENV"; fi
    runuser -u nexus -- "$PY" -m server.manage "$@"
  )
}

check_shared_env_has_no_key() {
  if grep -Eq "$KEY_RE" "$SHARED_ENV"; then
    die "$SHARED_ENV contains a TI key; move it to $TI_ENV (only nexus-ti may load it)"
  fi
}

# Everything below parses options and needs root; the functions above can be sourced and
# tested without either (SETUP_TI_LIB_ONLY=1).
[ "${SETUP_TI_LIB_ONLY:-0}" = 1 ] && return 0 2>/dev/null

REPO=${NEXUS_REPO:-/opt/nexus/repo}
VENV=${NEXUS_VENV:-/opt/nexus/venv}
DEFAULT_DB_URL="postgresql+psycopg://nexus:nexus@localhost:5432/nexus"
DB_URL=""
MODE=setup
START=1
while [ $# -gt 0 ]; do
  case "$1" in
    --db-url) DB_URL="$2"; shift 2 ;;
    --no-start) START=0; shift ;;
    --check) MODE=check; shift ;;
    --check-online) MODE=online; shift ;;
    -h|--help) awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
PY="$VENV/bin/python"

[ "$(id -u)" -eq 0 ] || die "run with sudo"
case "$REPO/" in /home/* | /root/*) die "NEXUS_REPO=$REPO is under /home or /root; the unit has ProtectHome=true. Use /opt/nexus/repo" ;; esac
case "$VENV/" in /home/* | /root/*) die "NEXUS_VENV=$VENV is under /home or /root; the unit has ProtectHome=true. Use /opt/nexus/venv" ;; esac
[ -f "$REPO/server/ti.py" ] || die "$REPO/server/ti.py not found (set NEXUS_REPO)"
[ -x "$PY" ] || die "$PY not found (set NEXUS_VENV)"

if [ "$MODE" != setup ]; then
  [ -f "$SHARED_ENV" ] || die "$SHARED_ENV missing: run setup first"
  check_shared_env_has_no_key
  if [ "$MODE" = online ]; then manage ti-check --online; else manage ti-check; fi
  exit $?
fi

say "1/7 system user 'nexus' (no login, no home)"
if id nexus >/dev/null 2>&1; then
  shell=$(getent passwd nexus | cut -d: -f7)
  case "$shell" in
    */nologin | */false) echo "exists (no login shell)" ;;
    *)
      [ "${NEXUS_ALLOW_LOGIN_USER:-0}" = 1 ] \
        || die "user 'nexus' exists with login shell $shell; nexus-ti would run as it. Use a system account (usermod -s /usr/sbin/nologin nexus) or set NEXUS_ALLOW_LOGIN_USER=1"
      echo "exists with login shell $shell (allowed by NEXUS_ALLOW_LOGIN_USER=1)"
      ;;
  esac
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
  if [ -n "$DB_URL" ]; then
    current=$( (load_env "$SHARED_ENV"; printf '%s' "${NEXUS_DB_URL:-}") )
    if [ "$current" != "$DB_URL" ]; then
      echo "WARNING: --db-url is ignored: $SHARED_ENV already sets a different NEXUS_DB_URL." >&2
      echo "         Edit that file by hand if the database moved." >&2
    fi
  fi
else
  (umask 077; printf 'NEXUS_DB_URL=%s\nNEXUS_LOG_LEVEL=INFO\n' "${DB_URL:-$DEFAULT_DB_URL}" > "$SHARED_ENV")
  echo "created with NEXUS_DB_URL"
fi
chown root:root "$SHARED_ENV"
chmod 600 "$SHARED_ENV"
check_shared_env_has_no_key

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
chown root:root "$TI_ENV"
chmod 600 "$TI_ENV"

say "5/7 database: init-db (creates/upgrades tables, idempotent) + lab indicators"
manage init-db
manage ti-import lab-indicators "$REPO/lab/ti/lab-indicators.csv"

say "6/7 systemd unit $UNIT"
tmp=$(mktemp)
sed -e "s|/opt/nexus/repo|$REPO|g" -e "s|/opt/nexus/venv|$VENV|g" \
  "$REPO/server/systemd/nexus-ti.service" > "$tmp"
if [ -f "$UNIT" ] && ! cmp -s "$tmp" "$UNIT"; then
  cp -p "$UNIT" "$UNIT.bak"
  echo "existing unit differs from the repo; saved as $UNIT.bak"
fi
install -m 644 -o root -g root "$tmp" "$UNIT"
rm -f "$tmp"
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
