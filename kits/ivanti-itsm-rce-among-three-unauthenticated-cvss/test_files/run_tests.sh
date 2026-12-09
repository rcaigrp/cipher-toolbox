#!/usr/bin/env bash
# Kit self-test for the Ivanti ITSM RCE defensive kit (CVE-2026-126124).
# Run: ./test_files/run_tests.sh    (from anywhere)
# Read-only. Uses test_files/make_samples.py to (re)build sample data and
# asserts detection rules + exposure-check behaviour. Prints PASS/FAIL counts.
set -u
KIT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$KIT"
PASS=0; FAIL=0
ok()   { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

echo "== 1. build sample data =="
python3 test_files/make_samples.py >/dev/null 2>&1 \
  && ok "make_samples.py ran" || bad "make_samples.py failed"

YAR=detection/ivanti-itsm-deser-rce.yar

echo "== 2. YARA rules (detection/ivanti-itsm-deser-rce.yar) =="
if command -v yara >/dev/null 2>&1; then
  yara "$YAR" test_files/samples/ > /tmp/yara_out.txt 2>/dev/null
  rc=$?
  (( rc == 0 )) && ok "yara scans sample dir (rc=0)" || bad "yara scan rc=$rc"
  grep -q Java_Serialization_Stream_Magic_In_File /tmp/yara_out.txt \
    && ok "magic-byte rule hits deser_stream.bin" \
    || bad "magic-byte rule did NOT hit deser_stream.bin"
  grep -q Ivanti_ITSM_Deser_Gadget_Markers /tmp/yara_out.txt \
    && ok "gadget-marker rule hits gadget_note.txt" \
    || bad "gadget-marker rule did NOT hit gadget_note.txt"
  grep -q clean.txt /tmp/yara_out.txt \
    && bad "rule false-positived on clean.txt" \
    || ok "clean.txt produced no hits"
else
  echo "  SKIP: yara not installed"
fi

echo "== 3. Sigma rules (detection/ivanti-itsm-deser-rce.yml) =="
python3 - <<'EOF' && ok "sigma YAML parses, 3 rules" || bad "sigma YAML parse failed"
import yaml, sys
docs=[d for d in yaml.safe_load_all(open("detection/ivanti-itsm-deser-rce.yml")) if d]
assert len(docs)==3, f"expected 3 rules, got {len(docs)}"
for d in docs: assert d.get("id") and d.get("detection"), "rule missing id/detection"
EOF

echo "== 4. Suricata rules (detection/ivanti-itsm-deser-rce.rules) =="
python3 - <<'EOF' && ok "suricata rules: 4 alerts, sids present" || bad "suricata rule check failed"
import re
rules=[l for l in open("detection/ivanti-itsm-deser-rce.rules") if l.startswith("alert")]
assert len(rules)==4, f"expected 4 alert rules, got {len(rules)}"
for r in rules:
    assert re.search(r"sid:\s*\d+;", r), "rule without sid"
    assert "msg:" in r and "classtype:" in r, "rule missing msg/classtype"
EOF

echo "== 5. check_exposure.sh =="
ITSM_ROOT=test_files/opt-ivanti ./check_exposure.sh >/dev/null 2>&1
(( $? == 1 )) && ok "vulnerable fake tree -> exit 1" || bad "vulnerable tree exit code wrong"
ITSM_ROOT=test_files/opt-ivanti ./check_exposure.sh --json 2>/dev/null | python3 -c "
import json,sys; d=json.load(sys.stdin)
assert d['verdict']=='CRITICAL' and d['findings']>=1, d" \
  && ok "--json output parses, verdict CRITICAL" || bad "--json output wrong"
./check_exposure.sh --json 2>/dev/null | python3 -c "
import json,sys; d=json.load(sys.stdin)
assert d['verdict']=='OK' and d['findings']==0, d" \
  && ok "--json clean host -> OK/0" || bad "--json clean host not OK"
./check_exposure.sh --help >/dev/null 2>&1 && ok "--help exit 0" || bad "--help failed"
./check_exposure.sh --bogus >/dev/null 2>&1
(( $? == 2 )) && ok "unknown option -> exit 2" || bad "unknown option handling wrong"

echo
echo "RESULT: $PASS passed, $FAIL failed"
(( FAIL == 0 ))