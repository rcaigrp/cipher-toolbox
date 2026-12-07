#!/bin/bash
# Vendor-guidance hardening steps for CVE-2026-125690. DRY-RUN by default.
# Usage: bash mitigate.sh          -> dry-run (prints only)
#        bash mitigate.sh --apply  -> stop service / block port
set -eu
for a in "$@"; do
  if [ "$a" = "--help" ] || [ "$a" = "-h" ]; then
    echo "Usage: mitigate.sh [--apply] [--help]"
    echo "DRY-RUN by default; --apply actually stops service/blocks port."
    exit 0
  fi
done
APPLY=0
for a in "$@"; do [ "$a" = "--apply" ] && APPLY=1; done

run() {
  if [ "$APPLY" -eq 1 ]; then echo "APPLY: $*"; "$@"; else echo "DRY-RUN: $*"; fi
}

echo "=== TeamViewer hardening (dry-run unless --apply) ==="

# 1. Stop the TeamViewer service if present
if command -v systemctl >/dev/null && systemctl list-units --type=service --all 2>/dev/null | grep -qi teamviewer; then
  run systemctl stop teamviewerd || run systemctl stop teamviewer
fi

# 2. Block inbound 5938 via iptables if present (only if it exists)
if command -v iptables >/dev/null && iptables -L INPUT -n 2>/dev/null | grep -q ':5938' ; then
  echo "5938 already appears to be handled (or check chain)."
else
  if command -v iptables >/dev/null; then
    run iptables -C INPUT -p tcp --dport 5938 -j DROP || run iptables -I INPUT -p tcp --dport 5938 -j DROP
  else
    echo "iptables not available; leave port 5938 blocked at the network firewall."
  fi
fi

# 3. Auto-update reminder (not settable safely here)
echo "ACTION: enable automatic TeamViewer updates on every managed client."
echo "ACTION: verify installed versions against TV-2026-1017; remove/stop affected apps that cannot be patched."
echo "=== done (mode: $([ "$APPLY" -eq 1 ] && echo APPLY || echo DRY-RUN)) ==="
