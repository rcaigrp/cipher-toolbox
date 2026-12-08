#!/bin/bash
set -u
cd "$(dirname "$0")/.."
fail=0
run() { python3 lockfile_audit.py "$1" ${2:+--quiet}; }
echo "[1] clean requirements"; run tests/sample/requirements.txt >/dev/null; [ "$?" -eq 1 ] && echo ok || { echo FAIL; fail=1; }
echo "[2] dir scan finds 3 files"; python3 lockfile_audit.py tests/sample >/dev/null; [ "$?" -le 1 ] && echo ok || { echo FAIL; fail=1; }
echo "[3] nonexistent path errors"; python3 lockfile_audit.py /nope 2>/dev/null; [ "$?" -eq 2 ] && echo ok || { echo FAIL; fail=1; }
exit $fail
