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
JSON_MODE=0

case "${1:-}" in
  -h|--help)
    cat <<USAGE
Usage: check_exposure.sh [--json] [--help]

Read-only exposure check for the Ivanti ITSM unauthenticated RCE
(CVE-2026-126124). Checks THIS machine only:
  1. Ivanti/ITSM install dirs and version files vs fixed version 2026.3.1.3
  2. Local listeners on ITSM-typical ports (80/443/8009/8080/8083/8443)
  3. Deserialization-probing markers in ITSM-typical log dirs

Options:
  --json   machine-readable output (JSON object on stdout)
  -h       this help
Environment:
  ITSM_ROOT=/path   add this tree to the searched roots for the version-file
                    and log-dir checks (for testing).
Exits 1 only when findings exist. Changes nothing.
USAGE
    exit 0 ;;
  --json) JSON_MODE=1; exec 3>&1 1>&2 ;;  # human text -> stderr; JSON verdict -> fd 3
  "") : ;;
  *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
esac

# findings collected for --json mode (one JSON object per line, appended)
JSON_FINDINGS_FILE="$(mktemp)"
trap 'rm -f "$JSON_FINDINGS_FILE"' EXIT
version_lt() { # version_lt A B : true if A < B (numeric components)
  [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -1)" = "$1" ] && [ "$1" != "$2" ]
}

json_escape() { python3 -c 'import json,sys; print(json.dumps(sys.argv[1]))' "$1"; }
add_finding() { # add_finding <section> <severity> <message>
  [[ $JSON_MODE -eq 1 ]] && {
    printf '{"section": %s, "severity": %s, "message": %s}\n' \
      "$(json_escape "$1")" "$(json_escape "$2")" "$(json_escape "$3")" \
      >> "$JSON_FINDINGS_FILE"
  }
  return 0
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
      FINDINGS=$((FINDINGS+1)); add_finding version warn "$f: version not parseable, verify manually"
    elif version_lt "$v" "$FIXED_VER"; then
      echo "    $f : version $v < $FIXED_VER -> VULNERABLE, patch required."
      FINDINGS=$((FINDINGS+1)); add_finding version critical "$f: version $v < $FIXED_VER, patch required"
    else
      echo "    $f : version $v >= $FIXED_VER -> appears patched (verify patch level with Ivanti)."
    fi
  done
fi

# --- 2. listeners -------------------------------------------------------------
echo
echo "[2] Listeners on ITSM-typical ports ($ITSM_PORTS):"
PORT_RE="$(printf '%s\n' $ITSM_PORTS | paste -sd'|' -)"
LISTEN="$(ss -H -tulnp 2>/dev/null | awk -v re="^($PORT_RE)$" '{ for (i = 5; i <= 6; i++) { if ($i ~ /:([0-9]+)$/) { port = $i; sub(/.*:/, "", port); if (port ~ re) print; break } } }' || true)"
if [[ -z "$LISTEN" ]]; then
  echo "    none listening."
else
  echo "$LISTEN" | sed 's/^/    /'
  while read -r netid state recvq sendq local peer proc; do
    # loopback-only binds are not reachable from the network
    case "$local" in
      127.0.0.1:*|\[::1\]:*) continue ;;
    esac
    echo "    WARNING: $netid listener on $local ($proc) bound beyond loopback - reachable from the network."
    FINDINGS=$((FINDINGS+1)); add_finding listener warn "network-bound listener on $local"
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
    HITS=$((HITS+n)); FINDINGS=$((FINDINGS+1)); add_finding logs warn "$d: $n file(s) with deserialization markers"
  fi
done
(( HITS == 0 )) && echo "    no marker hits in log dirs present."

# --- verdict --------------------------------------------------------------------
if [[ $JSON_MODE -eq 1 ]]; then
  # JSON mode: emit the verdict on stdout (fd 3); exit 1 only on findings, per README.
  exec 1>&3 3>&-
  if (( FINDINGS == 0 )); then VERDICT=OK; else VERDICT=CRITICAL; fi
  printf '{"verdict": %s, "findings": %d, "items": [' "$(json_escape "$VERDICT")" "$FINDINGS"
  sep=""
  while IFS= read -r line; do printf '%s%s' "$sep" "$line"; sep=","; done < "$JSON_FINDINGS_FILE"
  printf ']}\n'
  exit $(( FINDINGS > 0 ))
else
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
fi