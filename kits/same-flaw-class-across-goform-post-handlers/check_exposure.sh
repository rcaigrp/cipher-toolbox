#!/bin/bash
# Read-only exposure check for THIS machine.
set -u
echo "== check_exposure.sh (read-only, THIS machine) =="
# Listening services
echo
echo "-- listeners (ss -ltnp) --"
ss -ltnp 2>/dev/null || netstat -ltnp 2>/dev/null || echo "(ss/netstat unavailable)"
# Management-like ports in the local host (Edimax-ish admin ports 80/443/8080/8443)
echo
echo "-- management-ish ports (80/443/8080/8443) in use locally --"
for p in 80 443 8080 8443; do
  if ss -ltn 2>/dev/null | grep -qE ":$p[[:space:]]"; then
    echo "  port $p: LISTENING"
  else
    echo "  port $p: not listening"
  fi
done
# Any local processes named like Edimax-ish appliance
echo
echo "-- possible Edimax/AP related processes --"
ps aux | grep -iE 'edimax|eap|ap-management' | grep -v grep || echo "  none found"
echo
echo "== verdict =="
echo "This check is read-only and covers only this host. It does NOT prove"
echo "absence of vulnerable Edimax devices elsewhere. Treat /goform/ as"
echo "injectable until proven otherwise; see mitigate.sh for hardening."
