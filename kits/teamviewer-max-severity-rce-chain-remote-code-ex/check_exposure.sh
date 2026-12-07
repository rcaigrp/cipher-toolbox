#!/bin/bash
# Read-only exposure check for this machine. Exit 0 = no TeamViewer, 2 = findings.
set -u
if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  echo "Usage: check_exposure.sh [--help]"
  echo "Read-only TeamViewer exposure check. Exit 0 = clean, 2 = findings."
  exit 0
fi
echo "== TeamViewer exposure check (read-only) =="
reason=0

echo "-- installed packages"
if command -v dpkg >/dev/null && dpkg -l 2>/dev/null | grep -i teamviewer; then reason=2; fi
if command -v rpm >/dev/null && rpm -qa 2>/dev/null | grep -i teamviewer; then reason=2; fi
command -v teamviewer >/dev/null && { echo "teamviewer binary found: $(command -v teamviewer)"; reason=2; }

echo "-- running services"
if command -v systemctl >/dev/null; then systemctl list-units --type=service --all 2>/dev/null | grep -i teamviewer && reason=2
  else service --status-all 2>/dev/null | grep -i teamviewer && reason=2; fi

echo "-- listening ports (5938 = TeamViewer, plus any non-loopback listener)"
if command -v ss >/dev/null; then
  ss -tlnp 2>/dev/null | grep -E ':5938|0\.0\.0\.0:|\[::\]:' || true
  ss -tln 2>/dev/null | grep -i ':5938' && reason=2
fi

echo "-- sysctl: remote access helpers"
sysctl -n net.ipv4.ip_forward 2>/dev/null || true

echo "-- verdict"
if [ "$reason" -eq 2 ]; then
  echo "FINDING: TeamViewer present or port 5938 open. Confirm fixed version per TV-2026-1017 and enable auto-update."
else
  echo "OK: no TeamViewer found on this machine."
fi
exit $reason
