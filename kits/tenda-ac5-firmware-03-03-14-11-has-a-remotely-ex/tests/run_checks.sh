#!/usr/bin/env bash
set -u
cd "$(dirname "$0")/.."
fail=0
# 1. YAML detection file parses
python3 -c "import yaml;import sys; d=yaml.safe_load(open('detections/cve-2026-144937.yml')); assert d['id']; print('YAML OK')" || fail=1
# 2. Sigma logsource present
python3 -c "import yaml;d=yaml.safe_load(open('detections/cve-2026-144937.yml')); assert d['logsource']['product']=='tenda_ac5'; print('Sigma OK')" || fail=1
# 3. YARA matches sample positive, not negative
printf 'ucloud config event for 03.03.14.11\n' > /tmp/_pos.txt
printf 'benign page\n' > /tmp/_neg.txt
if yara detections/cve-2026-144937.yar /tmp/_pos.txt | grep -q Tenda; then echo "YARA pos OK"; else echo "YARA pos FAIL"; fail=1; fi
if yara detections/cve-2026-144937.yar /tmp/_neg.txt | grep -q Tenda; then echo "YARA neg FAIL"; fail=1; else echo "YARA neg OK"; fi
# 4. bash scripts syntax
bash -n check_exposure.sh && bash -n mitigate.sh && echo "bash syntax OK" || fail=1
# 5. check_exposure runs read-only
bash check_exposure.sh >/dev/null 2>&1 && echo "check_exposure runs OK" || { echo "check_exposure FAIL"; fail=1; }
# 6. mitigate dry-run does not apply
bash mitigate.sh | grep -q "dry-run" && echo "mitigate dry-run OK" || fail=1
exit $fail
