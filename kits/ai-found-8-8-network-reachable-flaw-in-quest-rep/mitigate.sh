#!/bin/bash
# Dry-run by default. Pass --apply to print (not execute) the hardening plan.
set -u
PLAN=$(cat <<'PLAN'
1. Block inbound non-allowlist traffic to Quest service ports at the host firewall.
2. Bind Quest services to 127.0.0.1 or a trusted segment only (no 0.0.0.0).
3. Restrict network access via security groups / firewall rules for the vendor service.
4. Add ingress monitoring/logging for Quest ports and alert on anomalies.
5. Inventory Quest installs and versions; confirm none are internet-reachable.
6. Track the vendor advisory and CVE before 2027-04-03; do not delay exposure limits.
PLAN
)
echo "$PLAN"
if [ "${1:-}" = "--apply" ]; then
  echo "--apply given: showing the plan above for manual execution (this script does NOT run changes automatically)."
  exit 0
fi
echo "DRY-RUN: no changes made. Re-run with --apply to confirm the plan."
