#!/bin/bash
# Hardening / workaround steps for Moxa MGate 5121 threat. DRY-RUN by default.
set -u
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
say() { echo "[$( [ $APPLY -eq 1 ] && echo APPLY || echo DRY-RUN )] $*"; }

echo "Moxa MGate 5121 hardening (dry-run unless --apply)"
say "Inventory MGate 5121 gateways on the OT/industrial VLAN (manual step — no fix here)"
say "Segment MGate 5121 gateways on an isolated OT/industrial VLAN; deny unauthenticated access from the general network"
say "Block unauthenticated access to the management/local interface at the edge/firewall (block log-clear endpoint)"
say "Restrict management interface to an admin subnet only"
say "Monitor for unauthenticated requests to log-clear/diff endpoint (deploy detection rules in detection/)"
say "Contact Moxa for an official advisory/patch; do NOT assume a patch exists"
if [ $APPLY -eq 1 ]; then
  echo "--apply: no automated changes made in this kit (all steps are network/inventory controls that must be done on owned infrastructure)."
  echo "Review each step and apply manually; this kit intentionally does not tamper with routing/firewall rules."
fi
