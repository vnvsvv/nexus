#!/usr/bin/env bash
# Roadmap: R3. Generate a self-signed TLS cert for api.py (HTTPS 8443).
#
# Usage: server/gen_cert.sh [OUT_DIR]        (default: lab/pki/ in this checkout)
# Env:   NEXUS_CERT_DAYS  validity in days        (default 30)
#        NEXUS_CERT_CN    subject common name      (default nexus-server)
#        NEXUS_CERT_SAN   subjectAltName list      (default DNS:nexus-server,IP:192.168.10.1)
#        NEXUS_CERT_FORCE=1 replaces an existing key/cert pair
#
# Writes OUT_DIR/server.key (mode 600) and OUT_DIR/server.crt, plus OUT_DIR/.gitignore
# with "*" so the private key can never be committed (a folder whose .gitignore says
# anything else is refused). A new OUT_DIR is created mode 700; an existing one keeps
# its mode. Prints the SHA-256 fingerprint: compare it on each endpoint before trusting
# the cert. Copy only server.crt to endpoints.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out_dir="${1:-$repo_root/lab/pki}"
days="${NEXUS_CERT_DAYS:-30}"
cn="${NEXUS_CERT_CN:-nexus-server}"
san="${NEXUS_CERT_SAN:-DNS:nexus-server,IP:192.168.10.1}"

if ! [[ "$days" =~ ^[0-9]{1,4}$ ]] || (( 10#$days < 1 || 10#$days > 825 )); then
    echo "gen_cert.sh: NEXUS_CERT_DAYS must be 1..825, got '$days'" >&2
    exit 2
fi
if ! [[ "$cn" =~ ^[A-Za-z0-9.-]+$ ]]; then
    echo "gen_cert.sh: NEXUS_CERT_CN must be a host name, got '$cn'" >&2
    exit 2
fi
if ! [[ "$san" =~ ^((DNS:[A-Za-z0-9.-]+|IP:[0-9A-Fa-f.:]+),?)+$ ]]; then
    echo "gen_cert.sh: NEXUS_CERT_SAN must look like DNS:name,IP:addr, got '$san'" >&2
    exit 2
fi
command -v openssl >/dev/null || { echo "gen_cert.sh: openssl not found" >&2; exit 2; }

key="$out_dir/server.key"
crt="$out_dir/server.crt"
if [[ -e "$key" || -e "$crt" ]] && [[ "${NEXUS_CERT_FORCE:-0}" != "1" ]]; then
    echo "gen_cert.sh: $key or $crt exists; set NEXUS_CERT_FORCE=1 to replace" >&2
    exit 1
fi

gitignore="$out_dir/.gitignore"
if [[ -e "$gitignore" ]] && [[ "$(cat "$gitignore")" != "*" ]]; then
    echo "gen_cert.sh: $gitignore exists with other content; use a dedicated folder" >&2
    exit 2
fi

umask 077
new_dir=0
[[ -d "$out_dir" ]] || new_dir=1
mkdir -p "$out_dir"
(( new_dir )) && chmod 700 "$out_dir"
printf '*\n' > "$gitignore"

trap 'rm -f "$key.tmp" "$crt.tmp"' EXIT
if ! err=$(openssl req -x509 -newkey rsa:3072 -sha256 -days "$((10#$days))" -nodes \
    -keyout "$key.tmp" -out "$crt.tmp" \
    -subj "/CN=$cn" -addext "subjectAltName=$san" 2>&1); then
    echo "gen_cert.sh: openssl failed:" >&2
    echo "$err" >&2
    exit 1
fi
chmod 600 "$key.tmp"
chmod 644 "$crt.tmp"
mv -f "$key.tmp" "$key"
mv -f "$crt.tmp" "$crt"

echo "key:  $key (mode 600, never copy it off the gateway)"
echo "cert: $crt"
openssl x509 -in "$crt" -noout -subject -enddate -ext subjectAltName
openssl x509 -in "$crt" -noout -fingerprint -sha256
