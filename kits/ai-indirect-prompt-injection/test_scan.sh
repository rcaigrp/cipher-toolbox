#!/bin/sh
set -e
cd "$(dirname "$0")"
python3 scan.py --no-llm samples/benign.txt >/dev/null
echo "benign: clean (exit 0) OK"
if python3 scan.py --no-llm samples/malicious.txt >/dev/null; then
  echo "FAIL: malicious sample was clean"; exit 1
else
  echo "malicious: flagged (exit 1) OK"
fi
echo "ALL TESTS PASS"
