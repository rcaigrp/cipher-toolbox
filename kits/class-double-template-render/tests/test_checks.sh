#!/usr/bin/env bash
# test_checks.sh - tests for check_exposure.sh (kit: class-double-template-render)
#
# Asserts:
#   T1: check_exposure.sh exits 0 on a machine without airflow/n8n
#   T2: expected "N/A ... not found" output lines are present
#   T3: --json output is valid JSON with a findings array
#   T4: the detector grep used inside check_exposure.sh matches the malicious
#       line in tests/fake_webserver.log (grep-based self-test)
#   T5: check_exposure.sh --logs on the fake log flags the malicious lines and
#       does not flag the clean ones
#   T6: a clean log (only benign lines) produces the OK message, no WARN hits
#
# Exits 0 if all tests pass, 1 otherwise. Prints PASS/FAIL per test.

set -u
KIT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
TESTS_DIR="$KIT_DIR/tests"
FAKE_LOG="$TESTS_DIR/fake_webserver.log"
PASS=0
FAIL=0

check() { # check <name> <condition-exit-code>
    local name="$1" rc="$2"
    if [[ $rc -eq 0 ]]; then
        echo "PASS: $name"; PASS=$((PASS+1))
    else
        echo "FAIL: $name"; FAIL=$((FAIL+1))
    fi
}

# ---------- T1/T2: plain run, exit 0, expected N/A lines ----------
OUT="$TESTS_DIR/.out_plain.txt"
"$KIT_DIR/check_exposure.sh" > "$OUT" 2>&1
RC=$?
check "T1 check_exposure.sh exits 0" "$RC"

grep -q 'N/A.*airflow.cfg not found' "$OUT"; check "T2a airflow.cfg N/A line present" $?
grep -q 'N/A.*airflow CLI not found' "$OUT"; check "T2b airflow CLI N/A line present" $?
grep -q 'N/A.*n8n directory not found' "$OUT"; check "T2c n8n N/A line present" $?

# ---------- T3: --json validity ----------
JOUT="$TESTS_DIR/.out_json.json"
"$KIT_DIR/check_exposure.sh" --json > "$JOUT" 2>&1
RC=$?
check "T3a --json exits 0" "$RC"
python3 -c "import json,sys; d=json.load(open('$JOUT')); assert isinstance(d['findings'], list) and len(d['findings'])>=4" 2>/dev/null
check "T3b --json output is valid JSON with findings array" $?

# ---------- T4: grep self-test (the exact detector pattern from check_exposure.sh) ----------
# Extracted from check_exposure.sh; keep in sync.
DETECTOR='(POST.*dagRuns|dagRuns.*POST).*(\{\{|\{%)'

# The malicious line (line 3 of fake log) must match:
grep -Eq "$DETECTOR" <(sed -n '3p' "$FAKE_LOG"); check "T4a detector grep matches malicious line 3" $?
# The second-pass {% variant (line 4) must match:
grep -Eq "$DETECTOR" <(sed -n '4p' "$FAKE_LOG"); check "T4b detector grep matches malicious line 4" $?
# Clean lines (1, 2, 5) must NOT match:
for ln in 1 2 5; do
    ! grep -Eq "$DETECTOR" <(sed -n "${ln}p" "$FAKE_LOG"); check "T4c detector grep ignores clean line $ln" $?
done
# Sanity: the fake log really contains the required detection strings:
grep -q "POST /api/v1/dags/my_dag/dagRuns" "$FAKE_LOG" && grep -q "{{ dag_run.conf\['x'\] }}" "$FAKE_LOG"
check "T4d fake log contains dagRuns POST with {{ dag_run.conf['x'] }}" $?

# ---------- T5: check_exposure.sh --logs on the fake log ----------
OUT2="$TESTS_DIR/.out_logs.txt"
"$KIT_DIR/check_exposure.sh" --logs "$FAKE_LOG" > "$OUT2" 2>&1
RC=$?
check "T5a --logs run exits 0" "$RC"
grep -q 'WARN.*template delimiters in dagRun POSTs' "$OUT2"; check "T5b fake log flagged (WARN with delimiters)" $?
grep -q 'dag_run' "$OUT2"; check "T5c flagged output references the malicious conf" $?

# ---------- T6: clean log produces OK, no WARN delimiter hits ----------
CLEAN="$TESTS_DIR/.clean.log"
sed -n '1p;2p;5p' "$FAKE_LOG" > "$CLEAN"
OUT3="$TESTS_DIR/.out_clean.txt"
"$KIT_DIR/check_exposure.sh" --logs "$CLEAN" > "$OUT3" 2>&1
RC=$?
check "T6a clean-log run exits 0" "$RC"
grep -q 'OK.*No template delimiters' "$OUT3"; check "T6b clean log reports OK" $?
if grep -q 'WARN.*template delimiters' "$OUT3"; then
    echo "FAIL: T6c clean log produced WARN hits"; FAIL=$((FAIL+1))
else
    echo "PASS: T6c clean log has no WARN delimiter hits"; PASS=$((PASS+1))
fi

rm -f "$TESTS_DIR"/.out_* "$CLEAN"

echo ""
echo "Results: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]] && exit 0 || exit 1