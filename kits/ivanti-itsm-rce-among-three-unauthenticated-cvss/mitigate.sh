#!/usr/bin/env bash
# Ivanti ITSM RCE (CVE-2026-126124) hardening / mitigation helper.
# DRY-RUN by default: prints every change it WOULD make, changes nothing.
# Only acts with an explicit --apply flag.
#
# Defensive only. The vendor fix is patching (Ivanti ITSM 2026.3.1.3, or the
# Nov 2026 Security Patch for on-prem 2025.3/2025.4/2026.1/2026.2). Until then
# the class-level mitigation is: do not expose the ITSM web app to untrusted
# networks, and watch for suspicious application child processes.
set -o pipefail

usage() {
  cat <<'EOF'
Usage: mitigate.sh [--apply] [--firewall-target PORT]

Dry-run by default. Shows the hardening steps it would take for the
Ivanti ITSM unauthenticated RCE (CVE-2026-126124):

  1. Detect local ITSM-typical listeners (80/443/8009/8080/8443/8083).
  2. Print a suggested firewall allow-list change (loopback/VPN-only) for any
     such listener. With --apply, add a rule that blocks external access to the
     chosen port using nft/ufw if available (else prints the manual command).
  3. Print log-review commands (grep over ITSM access logs) for signs of
     unauthenticated deserialization probing.

Options:
  --apply                 actually apply changes (default: dry run)
  --firewall-target PORT  port to restrict (default: 8080 if listening, else none)
  -h                      this help
EOF
}

APPLY=0
TARGET=""
[[ ${1:-} == -h || ${1:-} == --help ]] && { usage; exit 0; }
while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    --firewall-target) TARGET="${2:-}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown arg: $1" >&2; usage >&2; exit 2 ;;
  esac
done

run() { # run CMD... : execute or print
  if (( APPLY )); then
    echo "[apply] $*"
    "$@"
  else
    echo "[dry-run] would run: $*"
  fi
}

echo "== Ivanti ITSM RCE mitigation (CVE-2026-126124) - host $(hostname) =="
if (( APPLY )); then echo "Mode: APPLY (will change system)"; else echo "Mode: DRY-RUN (no changes)"; fi

# 1. detect listeners
echo
echo "[1] Local listeners on ITSM-typical ports:"
LISTENERS=$(ss -H -tulnp 2>/dev/null | awk '$5 ~ /:80$|:443$|:8009$|:8080$|:8443$|:8083$/' || true)
if [[ -z "$LISTENERS" ]]; then
  echo "    none found - nothing to restrict."
else
  echo "$LISTENERS" | sed 's/^/    /'
  if [[ -z "$TARGET" ]]; then
    # default: first listening port among the list
    TARGET=$(ss -H -tuln 2>/dev/null | awk '{print $5}' | grep -oE '[0-9]+$' | grep -E '^(80|443|8009|8080|8443|8083)$' | head -1 || true)
  fi
fi

# 2. firewall restriction suggestion
echo
echo "[2] Firewall restriction for port ${TARGET:-<none>}:"
if [[ -n "$TARGET" ]]; then
  if command -v ufw >/dev/null 2>&1; then
    run sudo ufw deny in proto tcp to any port "$TARGET" comment "Ivanti-ITSM CVE-2026-126124 restrict"
  elif command -v nft >/dev/null 2>&1; then
    run sudo nft add rule inet filter input tcp dport "$TARGET" drop
  else
    echo "[dry-run] no ufw/nft found; manual equivalent:"
    echo "    iptables -A INPUT -p tcp --dport $TARGET ! -i lo -j DROP   # or your FW vendor equivalent"
    (( APPLY )) && { echo "[apply] no firewall tool available - change NOT applied."; }
  fi
else
  echo "    no target port selected; nothing to do."
fi

# 3. log review helpers (read-only)
echo
echo "[3] Log review (read-only):"
for logdir in /var/log/ivanti /var/log/itsm /opt/ivanti/logs /var/log/httpd /var/log/nginx; do
  [[ -d "$logdir" ]] || continue
  echo "    found log dir: $logdir"
  grep -riE 'deserialize|ObjectInputStream|ysoserial|commonscollections|rO0AB|getRuntime' \
    "$logdir" 2>/dev/null | head -5 | sed 's/^/      /'
done
echo "    manual: grep -riE 'deserialize|ObjectInputStream|runtime' <itsm-access-log> | head"
echo
echo "Reminders:"
echo "  - Patch is the real fix: ITSM 2026.3.1.3, or Nov 2026 Security Patch (on-prem)."
echo "  - Until patched, restrict the ITSM web UI to VPN/allow-listed admins only."
echo "  - Re-run check_exposure.sh after patching."
