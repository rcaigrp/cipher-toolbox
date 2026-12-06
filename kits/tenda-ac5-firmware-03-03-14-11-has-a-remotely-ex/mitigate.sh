#!/usr/bin/env bash
# Hardening steps for CVE-2026-144937 context. DRY-RUN by default.
set -u
APPLY=0
for a in "$@"; do [ "$a" = "--apply" ] && APPLY=1; done

run() {
  echo ">> $*"
  if [ "$APPLY" = "1" ]; then eval "$*"; else echo "   (dry-run; not executed)"; fi
}

echo "DRY-RUN=$([ "$APPLY" = 1 ] && echo false || echo true)  (use --apply to change anything)"
run "systemctl status firewalld 2>/dev/null || true"
run "echo 'Confirm with device owner: expose only trusted LAN to AC5 management interface; block inbound from untrusted networks at the edge firewall'"
run "echo 'Confirm firmware version of each AC5 unit; do not rely on this machine check for external devices'"
run "echo 'If AC5 is unpatched, plan replacement/isolation; do not expose ucloud interface'"
run "echo 'No vendor patch available yet as of 2026-12-05; monitor NVD/vendor for guidance'"
