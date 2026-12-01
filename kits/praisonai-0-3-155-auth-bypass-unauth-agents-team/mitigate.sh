#!/bin/bash
# Dry-run by default; --apply to actually run (still prints, never edits files without --apply).
set -euo pipefail
APPLY=0
for a in "$@"; do [ "$a" = "--apply" ] && APPLY=1; done

run() { if [ "$APPLY" = "1" ]; then echo "APPLYING: $*"; else echo "DRY-RUN:  $*"; fi; }

echo "== PraisonAI auth-bypass mitigation (CVE-2026-140348) =="
echo "1) Upgrade aiui/PraisonAI to >= 0.3.155:"
run "pip install 'praisonai>=0.3.155' 'aiui>=0.3.155'"
echo
echo "2) Set AUTH_ENFORCE=true (note: does NOT gate unprefixed routes in <0.3.155):"
run "export AUTH_ENFORCE=true"
echo
echo "3) Gate unprefixed routes at the reverse proxy / firewall (recommended until upgrade):"
run "nginx: location ~ ^/(agents|teams|sessions|run)(/|\$) { return 403; }"
run "iptables: block inbound on aiui port for unauthenticated traffic"
echo
echo "4) Until upgrade: alert on any request to unprefixed routes (see hunt.md)."
echo "5) After upgrade: apply middleware at router level + regression test asserting 401 on unprefixed mounts."
if [ "$APPLY" = "0" ]; then echo
  echo "(dry run — pass --apply to execute; nothing was changed)"; fi
