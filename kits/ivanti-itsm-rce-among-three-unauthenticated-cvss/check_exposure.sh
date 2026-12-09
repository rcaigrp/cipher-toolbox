#!/usr/bin/env bash
# Ivanti ITSM RCE exposure check (CVE-2026-126124, CVSS 10.0, CWE-502).
# READ-ONLY. Checks THIS machine only:
#   1. Ivanti ITSM install dirs / version files, compared against the fixed
#      version 2026.3.1.3 (or the Nov 2026 Security Patch for on-prem
#      2025.3/2025.4/2026.1/2026.2).
#   2. Local listeners on ITSM-typical ports (80/443/8009/8080/8083/8443) and
#      whether they are bound to interfaces reachable from outside.
#   3. Signs of prior deserialization probing in ITSM-typical log dirs.
# Set ITSM_ROOT=/path to point at a test install tree (used for testing).
set -o pipefail

FIXED_VER="2026.3.1.3"
ITSM_PORTS="80 443 8009 8080 8083 8443"
FINDINGS=0

version_lt() { # version_lt A B : true if A < B (numeric components)
  [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ] && [ "$1" != "$2" ]
}

echo "== Ivanti ITSM exposure check (CVE-2026-126124) - $(hostname) - $(date -u +%FT%TZ) =="
echo "   read-only; fixed version = $FIXED_VER (NVD record for CVE-2026-126124)"
echo

# --- 1. install dirs / version files -----------------------------------------
echo "[1] Ivanti ITSM installs / version files:"
SEARCH_ROOTS=("${ITSM_ROOT:-}" /opt /usr/local /srv /var/lib)
VER_FILES=()
for root in "${SEARCH_ROOTS[@]}"; do
  [[ -z "$root" ]] && continue
  [[ -d "$root" ]] || continue
  while IFS= read -r f; do VER_FILES+=("$f"); done < <(
    find "$root" -maxdepth 4 \
      \( -ipath '*ivanti*' -o -ipath '*itsm*' -o -ipath '*itium*' \) \
      \( -name 'version*' -o -name 'VERSION*' -o -name '*build*' -o -name '*.version' \) \
      -type f -not -path '*/node_modules/*' 2>/dev/null | head -20
  )
done
if [[ ${#VER_FILES[@]} -eq 0 ]]; then
  echo "    no Ivanti/ITSM version files found -> ITSM not detected here (assuming not installed)."
else
  for f in "${VER_FILES[@]}"; do
    v=$(grep -hoE '[0-9]+(\.[0-9]+)+' "$f" 2>/dev/null | head -1)
    if [[ -z "$v" ]]; then
      echo "    $f : version string not parseable -> treat as UNKNOWN, verify manually."
      FINDINGS=$((FINDINGS+1))
    elif version_lt "$v" "$FIXED_VER"; then
      echo "    $f : version $v < $FIXED_VER -> VULNERABLE, patch required."
      FINDINGS=$((FINDINGS+1))
    else
      echo "    $f : version $v >= $FIXED_VER -> appears patched (verify patch level with Ivanti)."
    fi
  done
fi

# --- 2. listeners -------------------------------------------------------------
echo
echo "[2] Listeners on ITSM-typical ports ($ITSM_PORTS):"
LISTEN="$(ss -H -tulnp 2>/dev/null | grep -E ":($ITSM_PORTS)\s" || true)"
if [[ -z "$LISTEN" ]]; then
  echo "    none listening."
else
  echo "$LISTEN" | sed 's/^/    /'
  while read -r proto recv send local rest; do
    [[ "$local" == 127.0.0.1:* || "$local" == \[::1\]:* ]] && continue
    echo "    WARNING: $proto listener on $local bound beyond loopback - reachable from the network."
    FINDINGS=$((FINDINGS+1))
  done <<< "$LISTEN"
fi

# --- 3. log review ------------------------------------------------------------
echo
echo "[3] Deserialization-probing markers in ITSM-typical log dirs (read-only):"
LOGDIRS=(/var/log/ivanti /var/log/itsm /opt/ivanti/logs "${ITSM_ROOT:+$ITSM_ROOT/logs}" /var/log/httpd /var/log/nginx)
HITS=0
for d in "${LOGDIRS[@]}"; do
  [[ -n "$d" && -d "$d" ]] || continue
  n=$(grep -rliE 'rO0AB|ObjectInputStream|ysoserial|getRuntime' "$d" 2>/dev/null | wc -l)
  if (( n > 0 )); then
    echo "    $d : $n file(s) contain deserialization/SQLi markers - investigate."
    HITS=$((HITS+n)); FINDINGS=$((FINDINGS+1))
  fi
done
(( HITS == 0 )) && echo "    no marker hits in log dirs present."

# --- verdict --------------------------------------------------------------------
echo
if (( FINDINGS == 0 )); then
  echo "VERDICT: no exposure detected on this host (no ITSM install found, no network-exposed ITSM ports, no log markers)."
  echo "If ITSM runs elsewhere, check those hosts; this script checks THIS machine only."
  exit 0
else
  echo "VERDICT: $FINDINGS finding(s) - act per README (patch with ITSM 2026.3.1.3 / Nov 2026"
  echo "Security Patch; restrict network exposure meanwhile; investigate log hits)."
  exit 1
fi