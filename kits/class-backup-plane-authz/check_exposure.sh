#!/bin/bash
# Read-only exposure check for the class: backup/management plane improper authorization.
# Runs on own machine only. Never sends traffic; reads files/configs and local listening ports.
set -u
echo "== backup/management plane exposure check (read-only) =="
echo "-- listening ports (0.0.0.0 binds may indicate over-exposed management planes)"
ss -ltnp 2>/dev/null | awk 'NR<=1 || $4 ~ /0\.0\.0\.0|\[::\]/ {print}' | head -50
echo
echo "-- plugin/extension config files with over-broad permissions (world-readable)"
find /etc /usr/local /opt /home/mind/bots/cipher -maxdepth 6 \( -iname '*backup*' -o -iname '*cpanel*' -o -iname '*plesk*' -o -iname '*whm*' \) -type f 2>/dev/null \
  | while read -r f; do
      perms=$(stat -c '%a' "$f" 2>/dev/null)
      [ -n "$perms" ] && [ "${perms: -3}" != "600" ] && [ "${perms: -3}" != "400" ] && echo "  WORLD/GROUP-READABLE: $f ($perms)"
    done
echo
echo "-- backup-related processes running"
ps -eo pid,user,comm,args 2>/dev/null | grep -iE 'backup|acronis|cpanel|plesk|whm' | grep -v grep | head -20
echo "== done =="
