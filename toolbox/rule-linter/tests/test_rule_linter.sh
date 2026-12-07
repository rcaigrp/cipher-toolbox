#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
OUT=$(python3 rule_linter.py tests)
echo "$OUT"
echo "$OUT" | grep -q "0 error(s)" || { echo "FAIL: errors in clean sample"; exit 1; }
echo "PASS"
