#!/bin/bash
# small sample-data test for the Moxa MGate kit
set -euo pipefail
cd "$(dirname "$0")"

fail=0

# sample data: one should match YARA, one should not
printf 'GET /log/clear?diff=x HTTP/1.1\n' > /tmp/_kit_match
printf 'hello\n' > /tmp/_kit_clean
if [ -n "$(yara detection/mgate_log_clear.yar /tmp/_kit_match 2>/dev/null)" ]; then echo "PASS yara match"; else echo "FAIL yara match"; fail=1; fi
if [ -n "$(yara detection/mgate_log_clear.yar /tmp/_kit_clean 2>/dev/null)" ]; then echo "FAIL yara false-positive"; fail=1; else echo "PASS yara clean"; fi

# YAMLs parse
python3 -c "
import yaml,glob,sys
for f in glob.glob('detection/*.yml'):
    yaml.safe_load(open(f))
print('PASS yaml parse')" || fail=1

# scripts run
./check_exposure.sh >/tmp/_kit_out.txt && echo "PASS check_exposure.sh runs" || { echo "FAIL check_exposure.sh"; fail=1; }
./mitigate.sh >/dev/null && echo "PASS mitigate.sh dry-run" || { echo "FAIL mitigate.sh"; fail=1; }

exit $fail
