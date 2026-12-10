#!/usr/bin/env bash
# mitigate.sh — DRY-RUN by default. Prints the hardening steps for iNetVu 7715
# ACU exposure (CVE-2026-148947/148948/149026/148949 guidance).
# Changes NOTHING unless you pass --apply. Even with --apply it only touches
# THIS host's firewall/hosts files; it never contacts or reconfigures the ACU.
# Usage:
#   ./mitigate.sh              # dry run (default)
#   ./mitigate.sh --apply      # actually apply the local changes
set -u
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
rule(){ echo "$*"; }
run(){  # run <cmd...> in apply mode, echo in dry-run
  if [ "$APPLY" -eq 1 ]; then echo "  + RUN: $*"; "$@"; else echo "  ~ WOULD RUN: $*"; fi
}

hr(){ printf '%.0s-' {1..72}; echo; }
hr
echo "iNetVu 7715 mitigation plan — $(hostname) — mode: $([ $APPLY -eq 1 ] && echo APPLY || echo DRY-RUN)"
hr

echo
echo "STEP 1 (manual, vendor): patch every iNetVu 7715 ACU to firmware 9.11.1.1+"
echo "  This script cannot and will not touch the devices. Obtain firmware from"
echo "  C-COM Satellite Systems support (knowledge-base login), upgrade per vendor"
echo "  manual, then reboot and verify the version banner."
echo

echo "STEP 2 (local): block this host from reaching ACU management interfaces"
echo "  on the general network. ACUs typically listen on TCP 80 (plaintext HTTP,"
echo "  and CVE-2026-149026 puts passwords in GET query strings)."
echo "  Plan: only a designated management host/VLAN may reach ACU subnets."
for SUBNET in "10.66.0.0/16" "192.168.100.0/24"; do
  rule "  * block outbound to example ACU mgmt range $SUBNET (edit list to your real ACU subnets)"
  run sudo iptables -A OUTPUT -d "$SUBNET" -p tcp --dport 80 -j DROP 2>/dev/null \
    || echo "    (iptables failed or missing — see notes)"
done
echo

echo "STEP 3 (local): ensure no inbound management path to ACU subnets from"
echo "  untrusted interfaces. Add an INPUT drop for ACU subnets on external if."
run sudo iptables -A INPUT -s "10.66.0.0/16" -i "$(ip route | awk '/default/{print $5; exit}')" -j DROP 2>/dev/null \
  || echo "  (no default route/interface detected — skipped)"
echo

echo "STEP 4 (local, optional hardening): add ACU hosts to /etc/hosts pointing"
echo "  to a sinkhole ONLY if you are certain no legitimate management is needed"
echo "  from this host. Commented out by default — edit with sudo if you want it."
if [ "$APPLY" -eq 1 ]; then
  echo "  (skipped in apply mode by design: /etc/hosts entries are estate-specific;"
  echo "   add them manually, e.g.:  0.0.0.0 acu-01.site.example  # block legacy ACU)"
else
  echo "  ~ WOULD EDIT: /etc/hosts (manually, per-site)"
fi
echo

echo "STEP 5 (process, not scriptable):"
echo "  * Rotate ACU admin credentials after any confirmed exposure (the global"
echo "    session flaw, CVE-2026-148947, means an old password may not save you"
echo "    until firmware is patched)."
echo "  * Review ACU/access logs for deploy/stow/transmit events you didn't order."
echo "  * Keep the Suricata rules in detection/ loaded on the segment that sees"
echo "    ACU traffic; alert on any antenna-control verbs from non-mgmt hosts."
echo

hr
if [ "$APPLY" -eq 1 ]; then
  echo "APPLY complete. Review firewall rules with: sudo iptables -L -n | grep -E 'DROP'"
else
  echo "Re-run with --apply to make the changes above."
fi
hr
