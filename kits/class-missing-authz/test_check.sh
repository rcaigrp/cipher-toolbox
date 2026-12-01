#!/bin/bash
# Small test: YAML rule loads & has required keys; checker runs cleanly.
set -e
python3 - <<'PY'
import yaml
r = yaml.safe_load(open('detection_rules/detect-missing-authz-rest.yml'))
for k in ['title','logsource','detection','level']:
    assert k in r, k
assert r['detection']['condition'] == 'selection'
print('rule yaml: OK (%s, level=%s)' % (r['title'], r['level']))
PY
bash check_exposure.sh >/tmp/exposure_out.txt && grep -q '== done ==' /tmp/exposure_out.txt
echo 'checker: OK'
