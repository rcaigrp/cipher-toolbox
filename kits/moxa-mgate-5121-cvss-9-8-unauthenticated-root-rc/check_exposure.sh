#!/bin/bash
# Read-only exposure check for THIS machine.
set -u
KIT="$(cd "$(dirname "$0")" && pwd)"
echo "== Moxa MGate 5121 kit: local exposure check =="
echo
echo "[1] Listening TCP services (local):"
(ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null) | head -40
echo
echo "[2] Local Moxa-like processes:"
ps -ef | grep -iE 'moxa|mgate' | grep -v grep || echo "none found"
echo
echo "[3] Local config / install indicators:"
ls -d /opt/moxa* /usr/local/moxa* /etc/moxa* 2>/dev/null || echo "no MGate install dir found"
echo
echo "[4] Note: no fixed/patched version is published for the v2.0 issue. Any Moxa MGate 5121 running on"
echo "    this host is a HIGH RISK until Moxa confirms a patch. Check inventory/isolate."
