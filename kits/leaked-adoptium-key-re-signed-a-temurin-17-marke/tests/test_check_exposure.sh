#!/usr/bin/env bash
# test_check_exposure.sh — wiring test for check_exposure.py.
#
# Runs the exposure check against tests/fakeroot (a synthetic host tree with the
# incident's risky configs) and against an empty directory, and asserts that the
# expected findings appear / disappear. check_exposure.py is read-only and this
# test only creates files inside tests/, so nothing on the real system changes.
#
# Usage: bash tests/test_check_exposure.sh     (from the kit folder)
set -u
cd "$(dirname "$0")/.." || exit 2

PY=${PYTHON:-python3}
KITDIR=$(pwd)
KITPY=$PY
FAKE=tests/fakeroot
CLEAN=tests/_clean_root
TMP=tests/_tmp
fail=0

rm -rf "$CLEAN" "$TMP"; mkdir -p "$CLEAN" "$TMP"

echo "== fakeroot run =="
out="$TMP/fakeroot.txt"
rc_fake=0
"$PY" check_exposure.py --root "$FAKE" > "$out" 2>&1 || rc_fake=$?
cat "$out"

echo
echo "== expectations =="
check() { # name, expected rc, grep pattern (fixed string) or !prefix for absence
  name=$1; want_rc=$2; pat=$3
  if [ "$want_rc" != "$rc_fake" ]; then
    echo "[FAIL] $name: exit code $rc_fake, wanted $want_rc"; fail=1; return
  fi
  case "$pat" in
    '!'*) if grep -qF -- "${pat#!}" "$out"; then
            echo "[FAIL] $name: '$pat' unexpectedly present"; fail=1
          else echo "[PASS] $name"; fi ;;
    *) if grep -qF -- "$pat" "$out"; then echo "[PASS] $name"
          else echo "[FAIL] $name: missing '$pat'"; fail=1; fi ;;
  esac
}

check "apt repo finding"       1 "packages.adoptium.net"
check "AllowUnauthenticated"   1 "AllowUnauthenticated"
check "rpm gpgcheck=0"         1 "gpgcheck=0"
check "listener 8080"          1 "port 8080 is listening"
check "listener 50000"         1 "port 50000 is listening"
check "setup-java finding"     1 "without verify-signature"
check "jdk inventory finding"  1 "temurin-17.0.21"
check "verdict present"        1 "VERDICT: ACTION NEEDED"
check "docker section ran"     1 "adoptopenjdk/temurin images"
check "dnslog already blocked" 1 "dnslog.cn is blocked/nulled"

echo
echo "== clean root run =="
out2="$TMP/clean.txt"
rc_clean=0
(cd "$CLEAN" && "$KITPY" "$KITDIR/check_exposure.py" --root "$PWD") > "$out2" 2>&1 || rc_clean=$?
cat "$out2"
# The egress finding may legitimately fire on this real host (no local dnslog.cn
# block), so the clean root is only required to have NO high/medium findings.
if [ "$rc_clean" -le 1 ]; then
  echo "[PASS] clean root exits $rc_clean (no high/medium findings expected)"
else
  echo "[FAIL] clean root exited $rc_clean, wanted 0 or 1"; fail=1
fi
if grep -q "VERDICT:" "$out2"; then
  echo "[PASS] clean root prints a verdict"
else
  echo "[FAIL] clean root verdict missing"; fail=1
fi
if grep -qE "^\[(HIGH|MEDIUM)\]" "$out2"; then
  echo "[FAIL] clean root has high/medium findings"; fail=1
else
  echo "[PASS] clean root has no high/medium findings"
fi

echo
echo "== json mode =="
jout="$TMP/fakeroot.json"
"$PY" check_exposure.py --root "$FAKE" --json > "$jout" 2>/dev/null
if "$PY" -c "import json,sys; d=json.load(open('$jout')); assert d['summary']['high'] >= 3, d['report']['summary']"; then
  echo "[PASS] --json parses and counts >=3 high findings"
else
  echo "[FAIL] --json output invalid"; fail=1
fi

rm -rf "$CLEAN" "$TMP"
echo
if [ "$fail" -eq 0 ]; then echo "test_check_exposure.sh: ALL CHECKS PASSED"; else echo "test_check_exposure.sh: FAILURES ABOVE"; fi
exit "$fail"
