#!/bin/bash
# DRY-RUN by default. Use --apply to apply local hardening steps.
set -u
APPLY=0
for a in "$@"; do [ "$a" = "--apply" ] && APPLY=1; done
step() { echo "  $*"; }
if [ "$APPLY" -eq 0 ]; then echo "[DRY-RUN] would do:"; else echo "[APPLY]"; fi
step "1. Block POST to /goform/formWlbasic at perimeter/host firewall (e.g. iptables/nftables rule or reverse-proxy deny)"
step "2. Disable or restrict Edimax management interface (no internet exposure); restrict to trusted VLAN"
step "3. Inventory Edimax devices (BR-6288ACL 1.12, BR-6428NS 1.10 or any /goform/ user) in scope"
step "4. Monitor access/proxy logs for /goform/formWlbasic (see hunt.md)"
step "5. Do NOT run public PoC code; report to vendor (no response known)"
if [ "$APPLY" -eq 0 ]; then
  echo "No changes made. Re-run with --apply to apply local firewall/config changes (this host only)."
  exit 0
fi
echo "## This script does NOT perform destructive changes automatically."
echo "## Review and apply the above manually (iptables/nftables, proxy deny rules, VLAN ACLs)."
