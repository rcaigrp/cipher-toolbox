#!/usr/bin/env bash
# check_exposure.sh - READ-ONLY exposure check for CISA KEV 2026-12-23 items:
#   CVE-2026-125615  Movable Type / PowerCMS mt-wizard.cgi unauth RCE (CVSS v4 9.3)
#   CVE-2026-144980  Movable Type Data API observable discrepancy (CVSS v4 8.7, KEV)
#   CVE-2026-156441  Quantum CatDV Server <10.8.1 unauth account creation (CVSS 9.1, KEV)
#   CVE-2026-156442  Quantum CatDV Server <10.8.1 SQLi (CVSS 7.7, KEV)
#
# Checks THIS machine only. Read-only: nothing is modified, no network is
# scanned beyond localhost. Exit code: 0 = nothing suspicious found,
# 1 = exposure found, 2 = error.
set -u

usage() {
  cat <<'USAGE'
check_exposure.sh - read-only exposure check for the CISA KEV items added
2026-12-23 (Movable Type / PowerCMS + Quantum CatDV Server).

  CVE-2026-125615  Movable Type mt-wizard.cgi unauthenticated RCE
  CVE-2026-144980  Movable Type Data API observable discrepancy
  CVE-2026-156441  CatDV Server <10.8.1 unauthenticated account creation
  CVE-2026-156442  CatDV Server <10.8.1 SQL injection

Read-only: it looks for MT/CatDV files, listeners and packages on THIS
machine only. Nothing is modified and nothing remote is contacted.

Usage: check_exposure.sh [-h|--help]

Exit codes:
  0  no exposure artifacts found
  1  exposure artifacts found (see the [!] lines)
  2  error
USAGE
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
esac

VERDICT=0
warn() { echo "  [!] $*"; VERDICT=1; }
ok()   { echo "  [ok] $*"; }
info() { echo "  [i]  $*"; }

echo "== CISA KEV 2026-12-23 exposure check (read-only) =="
echo "Host: $(hostname)  Date: $(date -u +%FT%TZ)"

# ---------------------------------------------------------------- Movable Type
echo
echo "-- Movable Type / PowerCMS --"

MT_FOUND=0
MT_ROOTS=()
for base in /var/www /srv/www /opt /usr/local/www /usr/share; do
  [ -d "$base" ] || continue
  while IFS= read -r f; do
    MT_ROOTS+=("$f")
  done < <(find "$base" -maxdepth 5 \( -name 'mt-wizard.cgi' -o -name 'mt-data-api.cgi' -o -name 'mt-config.cgi' \) 2>/dev/null | head -40)
done

if [ "${#MT_ROOTS[@]}" -gt 0 ]; then
  MT_FOUND=1
  for root in "${MT_ROOTS[@]}"; do
    info "found MT artifact: $root"
  done

  # mt-wizard.cgi presence = the CVE-2026-125615 attack surface (Six Apart:
  # the file is only needed during initial install; delete it after).
  for root in "${MT_ROOTS[@]}"; do
    if [ "$(basename "$root")" = "mt-wizard.cgi" ]; then
      warn "mt-wizard.cgi exists on this host: CVE-2026-125615 attack surface. Six Apart guidance: DELETE it after installation."
      perms=$(stat -c '%a %U:%G' "$root" 2>/dev/null || stat -f '%Lp %Sg' "$root" 2>/dev/null)
      info "permissions: $perms"
    fi
  done

  # Version detection from mt-config.cgi / version files if present.
  for root in "${MT_ROOTS[@]}"; do
    if [ "$(basename "$root")" = "mt-config.cgi" ]; then
      info "mt-config.cgi: $root (check MT::Bootstrap / version constants manually)"
      grep -E '^\s*(StaticFilePath|ObjectFilePath|DataAPI)' "$root" 2>/dev/null | sed 's/^/      /'
    fi
  done
else
  ok "no Movable Type / PowerCMS artifacts found in common web roots"
fi

# Is a web server listening?
if command -v ss >/dev/null 2>&1; then
  LISTENERS=$(ss -ltnp 2>/dev/null | grep -E ':(80|443|8080)\b' || true)
  if [ -n "$LISTENERS" ]; then
    info "web-facing listeners on 80/443/8080:"
    echo "$LISTENERS" | sed 's/^/      /'
    if [ "$MT_FOUND" -eq 1 ]; then
      warn "Movable Type artifacts present AND a web listener is active - verify the MT install is patched (9.3.3 / 9.0.13 / 8.8.9 for the 12-22 fixes; 9.3.2+ for the wizard fix) and mt-wizard.cgi removed."
    fi
  else
    ok "no listeners on 80/443/8080"
  fi
fi

# ---------------------------------------------------------------- Quantum CatDV
echo
echo "-- Quantum CatDV Server --"

CATDV_FOUND=0
CATDV_HITS=$(find /opt /srv /var /usr/local -maxdepth 5 \( -iname '*catdv*' -o -iname 'catdv*' \) 2>/dev/null | head -20 || true)
if [ -n "$CATDV_HITS" ]; then
  CATDV_FOUND=1
  while IFS= read -r h; do
    info "found CatDV artifact: $h"
  done <<< "$CATDV_HITS"
  # A CatDV artifact on this host IS the exposure signal: CVE-2026-156441/-156442
  # have no vendor workaround, so anything we cannot prove patched must be flagged.
  warn "Quantum CatDV artifact present on this host. If the server is older than 10.8.1 it is exposed to CVE-2026-156441 (unauthenticated account creation, CWE-306) and CVE-2026-156442 (SQL injection, CWE-89) - both KEV, both exploited in the wild. Confirm the version, then upgrade to 10.8.1 or take it off the internet."
  # CatDV Server typically listens on 8080/443 via its app server (Tomcat-style).
  if command -v ss >/dev/null 2>&1; then
    CATDV_LISTEN=$(ss -ltnp 2>/dev/null | grep -iE 'catdv|:8080\b' || true)
    if [ -n "$CATDV_LISTEN" ]; then
      info "possible CatDV listeners:"
      echo "$CATDV_LISTEN" | sed 's/^/      /'
      warn "CatDV artifacts + listener present. Patch to 10.8.1 or take offline. KEV due date 2026-12-26: hunt for admin accounts you did not create and files written by the server process."
    fi
  fi
else
  ok "no Quantum CatDV Server artifacts found in common install paths"
fi

# ---------------------------------------------------------------- Package / version checks
echo
echo "-- Installed package versions (dpkg/rpm) --"
if command -v dpkg-query >/dev/null 2>&1; then
  PKGS=$(dpkg-query -W -f='${Package} ${Version}\n' 2>/dev/null | grep -iE 'movable|catdv|powercms|sixapart' || true)
  if [ -n "$PKGS" ]; then
    info "matched packages:"
    echo "$PKGS" | sed 's/^/      /'
  else
    ok "no movable-type/catdv/powercms packages registered with dpkg"
  fi
elif command -v rpm >/dev/null 2>&1; then
  PKGS=$(rpm -qa 2>/dev/null | grep -iE 'movable|catdv|powercms|sixapart' || true)
  if [ -n "$PKGS" ]; then
    info "matched packages:"
    echo "$PKGS" | sed 's/^/      /'
  else
    ok "no movable-type/catdv/powercms packages registered with rpm"
  fi
else
  info "no dpkg/rpm available - skipped"
fi

# ---------------------------------------------------------------- Verdict
echo
if [ "$VERDICT" -eq 0 ]; then
  echo "VERDICT: no Movable Type or Quantum CatDV exposure artifacts found on this machine."
  echo "This does NOT cover remote hosts - run the equivalent checks on any MT/CatDV servers you operate."
  exit 0
else
  echo "VERDICT: EXPOSURE ARTIFACTS FOUND. See [!] lines above."
  echo "Artifacts: Movable Type found=${MT_FOUND:-0}, Quantum CatDV found=${CATDV_FOUND:-0}."
  echo "Actions: patch MT to 9.3.3/9.0.13/8.8.9 (or 9.3.2+/9.0.12+/8.8.8 for the wizard fix) and delete mt-wizard.cgi;"
  echo "patch CatDV Server to 10.8.1 or take it offline. KEV remediation due 2026-12-26."
  exit 1
fi
