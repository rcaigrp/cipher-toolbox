#!/bin/bash
set -u
cd "$(dirname "$0")/.."
fail=0
check() { if [ "$2" = "$3" ]; then echo "PASS: $1"; else echo "FAIL: $1 (expected $2, got $3)"; fail=1; fi; }
bash check_exposure.sh --help >/dev/null 2>&1; check "sh --help exits 0" 0 $?
python3 check_exposure.py --help >/dev/null 2>&1; check "py --help exits 0" 0 $?
bash mitigate.sh --help >/dev/null 2>&1; check "mitigate --help exits 0" 0 $?
bash check_exposure.sh >/dev/null 2>&1; rc=$?; { [ "$rc" = 0 ] || [ "$rc" = 2 ]; } && echo "PASS: sh check exits valid" || { echo "FAIL: sh check exit $rc"; fail=1; }
python3 check_exposure.py >/dev/null 2>&1; rc=$?; { [ "$rc" = 0 ] || [ "$rc" = 2 ]; } && echo "PASS: py check exits valid" || { echo "FAIL: py check exit $rc"; fail=1; }
bash mitigate.sh >/dev/null 2>&1; check "mitigate dry-run exits 0" 0 $?
grep -q "DRY-RUN" <(bash mitigate.sh) && echo "PASS: dry-run prints DRY-RUN" || { echo "FAIL: dry-run output"; fail=1; }
exit $fail
