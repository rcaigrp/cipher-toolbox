#!/usr/bin/env bash
# mitigate.sh - Vendor-guidance hardening for CISA KEV 2026-12-23 items.
#
#   Movable Type / PowerCMS (CVE-2026-125615 mt-wizard.cgi unauth RCE,
#   CVE-2026-144980 Data API info disclosure + related):
#     - Six Apart workaround: DELETE mt-wizard.cgi (only needed during
#       initial install). The 12-22 advisory additionally says: disable
#       mt-data-api.cgi if unused, or allow-list mt.cgi / mt-data-api.cgi
#       to trusted IPs (web-server config).
#   Quantum CatDV Server (CVE-2026-156441 / CVE-2026-156442, both KEV,
#   exploited in the wild):
#     - No vendor workaround published. Only real fixes: upgrade to
#       CatDV Server 10.8.1 or take the server off the internet. This
#       script therefore only (a) locates CatDV installs, (b) prepares a
#       local firewall allow-list stub, (c) prints the account/file hunt
#       checklist. It does NOT stop or patch services by itself.
#
# DRY-RUN BY DEFAULT: prints every action. Real changes only with --apply.
# Never touches remote machines. Requires sudo for firewall changes (only
# when --apply and ufw exists).
set -u

APPLY=0
usage() {
  cat <<'USAGE'
mitigate.sh - vendor-guidance hardening for the CISA KEV items added
2026-12-23 (Movable Type / PowerCMS + Quantum CatDV Server).

DRY-RUN BY DEFAULT: every action is only printed. Real changes require
--apply, and even then only the actions listed below happen. No remote host
is ever contacted.

Usage: mitigate.sh [--apply]
       mitigate.sh [-h|--help]

Actions:
  --apply   move mt-wizard.cgi aside (dated .removed-YYYYMMDD backup, per
            Six Apart guidance); ask before doing the same to unused
            mt-data-api.cgi; optionally write a ufw allow-list stub.
            Never upgrades or stops any service.

What it will NOT do: upgrade Movable Type or CatDV Server, patch a service,
or touch anything off this machine.
USAGE
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  --apply)   APPLY=1 ;;
  "")        ;;
  *)         echo "mitigate.sh: unknown option '${1}' (try --help)" >&2; exit 2 ;;
esac
if [ "$APPLY" -eq 1 ]; then
  log() { echo "[APPLY]   doing: $*"; }
else
  log() { echo "[DRY-RUN] would: $*"; }
fi
act()  { echo "[APPLY]   doing: $*"; }
note() { echo "[note]    $*"; }

run() { # run <cmd...> - executes only when APPLY=1, else just logs
  if [ "$APPLY" -eq 1 ]; then "$@"; else echo "[DRY-RUN] would run: $*"; fi
}

echo "== CatDV / Movable Type KEV mitigation (dry-run by default) =="
echo "Host: $(hostname)  Date: $(date -u +%FT%TZ)  Mode: $([ $APPLY -eq 1 ] && echo APPLY || echo DRY-RUN)"
echo

# ---------------------------------------------------------------- 1. mt-wizard.cgi
echo "-- 1. Movable Type: remove mt-wizard.cgi (Six Apart workaround) --"
WIZ=$(find /var/www /srv/www /opt /usr/local/www /usr/share -maxdepth 6 -name 'mt-wizard.cgi' 2>/dev/null || true)
if [ -n "$WIZ" ]; then
  while IFS= read -r f; do
    log "move '$f' to '$f.removed-$(date +%Y%m%d)' (backup instead of delete, per vendor intent)"
    [ "$APPLY" -eq 1 ] && mv "$f" "$f.removed-$(date +%Y%m%d)" && echo "[APPLY]   moved: $f"
  done <<< "$WIZ"
else
  echo "[ok] no mt-wizard.cgi found in common web roots"
fi
echo

# ---------------------------------------------------------------- 2. mt-data-api.cgi
echo "-- 2. Movable Type: mt-data-api.cgi (disable if unused / allow-list) --"
API=$(find /var/www /srv/www /opt /usr/local/www /usr/share -maxdepth 6 -name 'mt-data-api.cgi' 2>/dev/null || true)
if [ -n "$API" ]; then
  while IFS= read -r f; do
    note "found Data API script: $f"
    note "If you do NOT use the Data API: rename it away (same backup pattern as mt-wizard.cgi)."
    note "If you DO use it: restrict mt.cgi and mt-data-api.cgi to trusted IPs in the web-server config (Apache <FilesMatch>/Require ip, nginx allow/deny). That is a web-server config change - apply it deliberately, not from this script."
  done <<< "$API"
  if [ "$APPLY" -eq 1 ]; then
    ans=""
    if [ -t 0 ]; then read -r -p "Rename Data API script(s) away as backup? [y/N] " ans
    else note "stdin is not a terminal - skipping the Data API rename (re-run interactively to do it)"; fi
    if [ "$ans" = "y" ] || [ "$ans" = "Y" ]; then
      while IFS= read -r f; do mv "$f" "$f.disabled-$(date +%Y%m%d)" && echo "[APPLY]   moved: $f"; done <<< "$API"
    fi
  fi
else
  echo "[ok] no mt-data-api.cgi found in common web roots"
fi
echo

# ---------------------------------------------------------------- 3. CatDV: locate
echo "-- 3. Quantum CatDV Server: locate install (no vendor workaround exists) --"
CATDV=$(find /opt /srv /var /usr/local -maxdepth 5 -iname '*catdv*' 2>/dev/null | head -10 || true)
if [ -n "$CATDV" ]; then
  echo "[!] CatDV artifacts found on THIS machine:"
  echo "$CATDV" | sed 's/^/      /'
  note "REQUIRED: upgrade to CatDV Server 10.8.1 (fixes CVE-2026-156441 + CVE-2026-156442, both KEV, exploited in the wild)."
  note "If you cannot patch today: remove this server from the internet (firewall allow-list below) and run the hunt checklist in hunt.md:"
  note "  - list all CatDV accounts; remove any you did not create (attacker-created admin accounts per THN)"
  note "  - look for files written by the CatDV service account in web/app directories"
else
  echo "[ok] no CatDV artifacts found on this machine"
fi
echo

# ---------------------------------------------------------------- 4. firewall allow-list stub
echo "-- 4. Optional: local firewall allow-list for a CatDV/MT box (ufw) --"
if command -v ufw >/dev/null 2>&1; then
  if [ "$APPLY" -eq 1 ]; then
    note "Would add ufw rules restricting CatDV Server (default 8080) and MT ports to your management IPs."
    ips=""
    if [ -t 0 ]; then read -r -p "Enter comma-separated allowed IPs (blank = skip): " ips
    else note "stdin is not a terminal - skipping the ufw allow-list (re-run interactively)"; fi
    if [ -n "$ips" ]; then
      IFS=',' read -ra IPARR <<< "$ips"
      for ip in "${IPARR[@]}"; do
        ip=$(echo "$ip" | xargs)
        run ufw allow from "$ip" to any port 8080 proto tcp comment 'catdv-mgmt-allowlist'
        run ufw allow from "$ip" to any port 80,443 proto tcp comment 'mt-mgmt-allowlist'
      done
    fi
  else
    log "ufw allow from <MGMT_IP> to any port 8080 proto tcp comment 'catdv-mgmt-allowlist' (repeat per mgmt IP)"
    log "ufw allow from <MGMT_IP> to any port 80,443 proto tcp comment 'mt-mgmt-allowlist'"
    note "Do NOT enable ufw on a box whose only management path you have not confirmed - lock yourself out. Verify console access first."
  fi
else
  echo "[ok] ufw not present; use your distro firewall (firewalld/nftables) manually with the same intent"
fi
echo

# ---------------------------------------------------------------- 5. reminders
echo "-- 5. What this script does NOT do --"
note "- It cannot upgrade Movable Type or CatDV. Do that from the vendor download portals:"
note "    Movable Type: https://movabletype.org/news/2026/12/mt-933-released.html (9.3.3 / 9.0.13 / 8.8.9)"
note "    CatDV Server: https://www.quantum.com/en/service-support/downloads-and-firmware/catdv/ (10.8.1)"
note "- It does not scan or touch remote hosts."
note "- EOL Movable Type installs (back to 3.3) have no vendor fix path: remove mt-wizard.cgi AND mt-data-api.cgi and take them off the internet."
echo
echo "Done. Re-run check_exposure.sh after applying to confirm."
