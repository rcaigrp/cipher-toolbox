#!/usr/bin/env bash
# mitigate.sh — hardening / workaround steps for the DrayTek Vigor2960
# mainfunction.cgi command-injection trio (CVE-2026-155181/155182/155183).
#
# DRY-RUN BY DEFAULT: prints exactly what it WOULD change. Only makes changes
# with the explicit --apply flag. Defensive only — no exploit content.
#
# The real fix is firmware 1.5.1.7 (not done here — firmware upgrades are a
# manual/device action). This script covers the surrounding hardening:
#   1. Remove WAN access to the admin UI (the three flaws are authenticated;
#      cutting WAN admin removes the remote precondition).
#   2. Restrict management access to a management VLAN/VPN only.
#   3. Apply the ACL workaround for the UN-FIXED unauthenticated auth-bypass
#      sibling (DRV2960-0002) — the vendor declined to fix it in firmware.
#   4. Audit config for rogue admin accounts / unexpected static routes.
#
# Usage:
#   ./mitigate.sh            # dry-run: print planned changes
#   ./mitigate.sh --apply    # actually apply (still only touches THIS host's
#                            #   local firewall; it does NOT reconfigure a remote
#                            #   router — device-side steps are printed as guidance)

set -u

APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1

BOLD=$(tput bold 2>/dev/null || true); RED=$(tput setaf 1 2>/dev/null || true)
YEL=$(tput setaf 3 2>/dev/null || true); GRN=$(tput setaf 2 2>/dev/null || true); RST=$(tput sgr0 2>/dev/null || true)
[ -t 1 ] || { BOLD=; RED=; YEL=; GRN=; RST=; }

mode="DRY-RUN (no changes)"
[ "$APPLY" -eq 1 ] && mode="APPLY (will make local changes)"

echo "${BOLD}DrayTek Vigor2960 mitigation — $mode${RST}"
echo "----------------------------------------------------------------"

changed=0

run_or_print() {
  # run_or_print "<description>" "<command...>"
  local desc="$1"; shift
  echo "  ${BOLD}STEP:${RST} $desc"
  if [ "$APPLY" -eq 1 ]; then
    echo "  ${GRN}-> applying:${RST} $*"
    if "$@"; then
      changed=$((changed+1))
      echo "  ${GRN}   applied.${RST}"
    else
      echo "  ${RED}   FAILED (exit $?).${RST}"
    fi
  else
    echo "  ${YEL}-> would run:${RST} $*"
  fi
  echo
}

# --- 1. Remove WAN access to the admin UI (local firewall guidance). ---
echo "${BOLD}[1] Remove WAN access to the router admin UI${RST}"
echo "  The 3 CVE'd flaws require an authenticated admin session (CVSS PR:H)."
echo "  Removing WAN reachability to the admin UI removes the remote precondition."
echo "  ${YEL}Device-side:${RST} on the Vigor, disable 'Web Management Access' from WAN"
echo "  (Web User Interface -> Access Access Control), or set the admin UI to LAN-only."
echo "  ${YEL}Perimeter:${RST} block inbound TCP 80/443 (and 8080/8443) to the router's"
echo "  WAN IP at your edge firewall. Example (local host firewall, dry-run):"
if command -v ufw >/dev/null 2>&1; then
  run_or_print "block inbound web admin to this host (ufw)" ufw deny in proto tcp to any port 80,443,8080,8443
elif command -v iptables >/dev/null 2>&1; then
  run_or_print "block inbound web admin to this host (iptables)" iptables -A INPUT -p tcp -m multiport --dports 80,443,8080,8443 -j DROP
else
  echo "  (no ufw/iptables available on this host — apply the equivalent at your edge firewall)"
fi

# --- 2. Restrict management to a management VLAN/VPN. ---
echo "${BOLD}[2] Restrict management access to a mgmt VLAN/VPN only${RST}"
echo "  ${YEL}Device-side:${RST} move admin access to a dedicated management VLAN or"
echo "  VPN; do not expose it on the general LAN or WAN."
echo "  ${YEL}Perimeter:${RST} allow admin-UI access only from the mgmt subnet."
run_or_print "allow admin UI only from mgmt subnet 10.0.0.0/24 (ufw example)" \
  ufw allow from 10.0.0.0/24 to any port 443 proto tcp

# --- 3. ACL workaround for the UN-FIXED auth-bypass sibling (DRV2960-0002). ---
echo "${BOLD}[3] ACL workaround for un-fixed unauthenticated bypass (DRV2960-0002)${RST}"
echo "  ${RED}IMPORTANT:${RST} this sibling has NO CVE and the vendor declined to fix it"
echo "  in firmware. Upgrading to 1.5.1.7 does NOT close it. Keep blocking the hidden"
echo "  APM upload path at the perimeter even after the upgrade."
run_or_print "deny inbound to the APM upload path at edge (guidance: block apmupload URI)" \
  echo "EDGE-FIREWALL/WAF: deny requests containing 'apmupload' to the router WAN IP"

# --- 4. Config audit for rogue accounts / static routes. ---
echo "${BOLD}[4] Post-incident config audit${RST}"
echo "  After any hit or upgrade, audit the router config for:"
echo "    - rogue admin accounts (local users with admin/web-admin privilege)"
echo "    - unexpected static routes"
echo "    - changed web-auth / captive-portal settings"
echo "  Diff a known-good config backup against the current config."
run_or_print "record audit reminder (no-op)" echo "AUDIT: check admin accounts, static routes, web-auth settings"

# --- Summary ---
echo "----------------------------------------------------------------"
if [ "$APPLY" -eq 1 ]; then
  echo "${GRN}${BOLD}Done.${RST} $changed local change(s) applied. Device-side and"
  echo "perimeter steps above are guidance — apply them on the Vigor / edge firewall."
else
  echo "${YEL}${BOLD}DRY-RUN complete.${RST} Nothing was changed. Re-run with --apply to"
  echo "make the LOCAL firewall changes. Device-side and perimeter steps are guidance."
fi
echo "Reminder: firmware 1.5.1.7 is the real fix for the 3 CVEs; DRV2960-0002 stays"
echo "open (ACL workaround only)."
exit 0