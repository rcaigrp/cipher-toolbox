#!/usr/bin/env bash
# Self-test for check_trusted_exec.sh. The script scans the REAL /tmp by
# design, so the test plants a sandbox file under /tmp with a unique name and
# removes it afterwards. Nothing else on the system is touched.
set -u
HERE="$(cd "$(dirname "$0")/.." && pwd)"
SCRIPT="$HERE/scripts/check_trusted_exec.sh"
fail=0
chk() { if [ "$1" = "$2" ]; then echo "  ok: $3"; else echo "  FAIL: $3 (got '$1' want '$2')"; fail=1; fi; }

TAG="te_selftest_$$"
PLANT="/tmp/${TAG}_payload.bin"
cleanup() { rm -f "$PLANT"; }
trap cleanup EXIT

echo "== test 1: script runs read-only, exits 0 or 1 =="
"$SCRIPT" >/dev/null 2>&1; rc=$?
chk "$([ $rc -eq 0 ] || [ $rc -eq 1 ] && echo yes)" "yes" "exit 0/1 (got $rc)"

echo "== test 2: finds an exactly-4096-byte file under /tmp =="
printf 'y%.0s' {1..4096} > "$PLANT"
sz=$(stat -c %s "$PLANT")
chk "$sz" "4096" "planted file is 4096 bytes"
out=$("$SCRIPT" 2>/dev/null | grep -c "${TAG}_payload" || true)
chk "$out" "1" "script reports the planted 4096B file (got $out)"

echo "== test 3: --badhash flags a file whose sha256 matches =="
h=$(sha256sum "$PLANT" | awk '{print $1}')
out2=$("$SCRIPT" --badhash "$h" 2>/dev/null | grep -c "matching supplied bad hash" || true)
chk "$out2" "1" "badhash match reported once (got $out2)"

echo "== test 4: --badhash with a wrong hash reports nothing =="
out3=$("$SCRIPT" --badhash "0000000000000000000000000000000000000000000000000000000000000000" 2>/dev/null | grep -c "matching supplied bad hash" || true)
chk "$out3" "0" "no false match (got $out3)"

echo "== test 5: --json accepted, no crash =="
"$SCRIPT" --json >/dev/null 2>&1; rc5=$?
chk "$([ $rc5 -le 1 ] && echo yes)" "yes" "--json exit 0/1 (got $rc5)"

echo "== test 6: --help exits 0 =="
"$SCRIPT" --help >/dev/null 2>&1; chk "$?" "0" "--help exit 0"

cleanup
if [ "$fail" -eq 0 ]; then echo "ALL TESTS PASSED"; else echo "SOME TESTS FAILED"; fi
exit $fail
