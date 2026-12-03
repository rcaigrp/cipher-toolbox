#!/bin/bash
# Read-only exposure check for Weborf <1.8. Local machine only.
set -u
echo "=== Weborf exposure check ==="
ver=""
if command -v weborf >/dev/null 2>&1; then
  ver=$(weborf --version 2>&1 | head -1)
elif command -v weborf-daemon >/dev/null 2>&1; then
  ver=$(weborf-daemon --version 2>&1 | head -1)
fi
echo "weborf binary: ${ver:-not found}"
if command -v dpkg >/dev/null 2>&1; then
  dpkg -l | grep -i weborf || echo "dpkg: no weborf package"
fi
echo
echo "-- listening web services (weborf-ish ports) --"
ss -tlnp 2>/dev/null | grep -iE 'weborf|:80[0-9]{2}|:81' || echo "none obvious"
echo
echo "-- config files --"
for f in /etc/weborf/weborf.conf /etc/weborf.conf /opt/weborf/weborf.conf; do
  [ -f "$f" ] && echo "found: $f" && grep -iE '^(user|uid|daemon|auth|webdav)' "$f" 2>/dev/null | head -20
done
echo
echo "-- weborf processes --"
ps aux 2>/dev/null | grep -i weborf | grep -v grep || echo "none running"
echo
echo "=== VERDICT ==="
if [ -z "$ver" ]; then
  echo "No weborf found on this machine — exposure unlikely locally."
else
  echo "Review: confirm version >= 1.8. If <1.8 or unconfirmed, treat host as EXPOSED."
fi
