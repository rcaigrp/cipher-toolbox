#!/bin/bash
# Read-only exposure check for THIS machine.
set -u
RED=0
echo "== Installed Quest-ish packages =="
for p in quest quest-core quest-svc; do
  if dpkg -l 2>/dev/null | grep -qw "$p"; then echo "FOUND: $p"; RED=$((RED+1)); fi
done
if command -v rpm >/dev/null && rpm -qa 2>/dev/null | grep -qi quest; then echo "FOUND (rpm): quest"; RED=$((RED+1)); fi
echo "== Listening sockets (non-loopback) =="
ss -ltn 2>/dev/null | awk 'NR>1 && $4 !~ /127\.0\.0\.1/ && $4 !~ /\[::1\]/ {print}' | tee /dev/stderr
echo "== Quest-related processes =="
ps -eo pid,user,args | grep -i quest | grep -v grep || echo "(none)"
echo "== Verdict =="
if [ "$RED" -gt 0 ]; then echo "WARN: Quest software found; restrict network exposure and monitor."; else echo "INFO: no Quest packages detected. Verify nothing Quest-like is installed and restrict any services manually."; fi
echo "Note: ZDI-CAN-34047 is unpublished; no IOCs exist yet. Heuristic only."
