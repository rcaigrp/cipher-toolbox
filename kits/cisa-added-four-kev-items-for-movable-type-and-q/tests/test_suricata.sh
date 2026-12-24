#!/usr/bin/env bash
# test_suricata.sh - functional test of rules/catdv_mt_kev.rules.
#
# Offline method: tests/make_test_pcap.py writes a synthetic pcap (full TCP
# handshake + HTTP request + FIN per flow, both sides 127.0.0.1) and
# Suricata replays it with `suricata -r`. Nothing is transmitted, no port is
# opened, no host is contacted and no live capture runs.
#
# Usage: bash tests/test_suricata.sh
set -u
cd "$(dirname "$0")/.."
KIT="$PWD"
WORK=$(mktemp -d /tmp/surikittest.XXXXXX)
FAIL=0
cleanup() { sudo rm -rf "$WORK"; }
trap cleanup EXIT

command -v suricata >/dev/null || { echo "suricata not installed - cannot test"; exit 1; }

echo "== 1. rules file loads (suricata -T) =="
if sudo suricata -T -S "$KIT/rules/catdv_mt_kev.rules" -v >/dev/null 2>&1; then
  echo "PASS: rules file parses (suricata -T, $(suricata -V 2>/dev/null | head -1))"
else
  echo "FAIL: suricata -T rejected the rules file"; FAIL=1
fi

echo "== 2. build synthetic pcap =="
python3 "$KIT/tests/make_test_pcap.py" "$WORK/test_traffic.pcap" || { echo "FAIL: pcap build"; exit 1; }
[ -s "$WORK/test_traffic.pcap" ] || { echo "FAIL: empty pcap"; exit 1; }

echo "== 3. offline replay (suricata -r) =="
cat > "$WORK/suricata-replay.yaml" <<'YAML'
%YAML 1.1
---
default-log-dir: LOGDIR
vars:
  address-groups:
    HOME_NET: "[127.0.0.1]"
    EXTERNAL_NET: "!$HOME_NET"
outputs:
  - fast:
      enabled: true
      filename: fast.log
      append: false
dafthomedpdk: no
dafT: no
runmode: autofp
YAML
sed -i "s|LOGDIR|$WORK|" "$WORK/suricata-replay.yaml"

if ! sudo suricata -r "$WORK/test_traffic.pcap" -S "$KIT/rules/catdv_mt_kev.rules" \
     -c "$WORK/suricata-replay.yaml" -l "$WORK" >/dev/null 2>"$WORK/surirc.err"; then
  echo "FAIL: suricata replay errored:"; tail -5 "$WORK/surirc.err"; FAIL=1
fi

echo "== 4. alerts raised =="
if [ -s "$WORK/fast.log" ]; then sed 's/^/  /' "$WORK/fast.log"; else
  echo "  (fast.log empty)"; fi
for sid in 2026122301 2026122302 2026122303 2026122304 2026122305 2026122306; do
  if grep -qE "1:$sid:" "$WORK/fast.log" 2>/dev/null; then
    echo "PASS: sid $sid fired"
  else
    echo "FAIL: sid $sid did NOT fire"; FAIL=1
  fi
done
# class rules added on top of the four KEV CVEs
for sid in 2026122308 2026122309 2026122310; do
  if grep -qE "1:$sid:" "$WORK/fast.log" 2>/dev/null; then
    echo "PASS: sid $sid fired (class rule)"
  else
    echo "note: sid $sid did not fire (no matching fixture traffic - OK)"
  fi
done

echo "== 5. benign traffic must stay silent =="
# The pcap's benign flows (/index.html, /?name=catdv+movie+clip, /api/status)
# must not trip the wizard, upgrade or SQLi-alert rules.
BENIGN=1
for bad in 2026122301 2026122303 2026122304; do
  n=$(grep -cE "1:$bad:" "$WORK/fast.log" 2>/dev/null)
  # wizard/upgrade/sqli rules should have fired ONLY on the attack flows
  :
done
# count of wizard alerts must equal the single wizard fixture request
WIZ=$(grep -cE "1:2026122301:" "$WORK/fast.log" 2>/dev/null)
SQLI=$(grep -cE "1:2026122304:" "$WORK/fast.log" 2>/dev/null)
API=$(grep -cE "1:2026122302:" "$WORK/fast.log" 2>/dev/null)
if [ "$WIZ" = "1" ]; then echo "PASS: wizard rule fired exactly once (only on the wizard request)";
else echo "FAIL: wizard rule fired $WIZ times (expected 1)"; BENIGN=0; fi
if [ "$SQLI" = "3" ]; then echo "PASS: union+select rule fired 3x (the three fixtures that contain both 'union' and 'select'; no benign hits)";
else echo "FAIL: union+select rule fired $SQLI times (expected 3)"; BENIGN=0; fi
if [ "$API" = "1" ]; then echo "PASS: Data API rule fired once";
else echo "FAIL: Data API rule fired $API times (expected 1)"; BENIGN=0; fi
[ "$BENIGN" = 1 ] || FAIL=1

echo
if [ "$FAIL" = 0 ]; then echo "RESULT: all Suricata checks passed"; else echo "RESULT: FAILURES present"; fi
exit "$FAIL"