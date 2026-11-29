#!/usr/bin/env bash
set -u
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
echo "== Mitigation dry-run for CVE-2026-138201 (use --apply to change) =="
steps=(
  "Isolate DIR-629 from untrusted networks (physical/VLAN segmentation, firewall deny inbound 80/443/123 from internet)"
  "Disable or firewall the NTP time service on the DIR-629 / upstream router (block inbound UDP/123 from untrusted sources)"
  "Remove inbound HTTP/HTTPS access to the DIR-629 management UI (allow only management VLAN)"
  "Check D-Link for a firmware patch for 1.03.B01_CN; apply if available"
  "Enable logging/monitoring for DEVICE.TIME.php requests and NTP service errors"
  "Rotate/check any credentials and review logs for suspicious NTP activity"
)
for i in "${!steps[@]}"; do
  s="${steps[$i]}"
  if [ "$APPLY" -eq 1 ]; then
    echo "[APPLY-ONLY] $s (manual steps; not auto-executed)"
  else
    echo "[DRY-RUN] $s"
  fi
done
echo "Note: DIR-629 is a consumer router; many steps require physical/network admin access outside this host."
[ "$APPLY" -eq 0 ] && echo "Dry run - no changes made. Re-run with --apply to acknowledge."
