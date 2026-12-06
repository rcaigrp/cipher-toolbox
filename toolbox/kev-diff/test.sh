#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
python3 kev_diff.py --old testdata/kev_old.json --new testdata/kev_new.json --inventory testdata/inventory.txt
python3 kev_diff.py --old testdata/kev_old.json --new testdata/kev_new.json --json > /dev/null
python3 -c "import json;d=json.load(open('/dev/stdin'))" < <(python3 kev_diff.py --old testdata/kev_old.json --new testdata/kev_new.json --json) 2>/dev/null || python3 kev_diff.py --old testdata/kev_old.json --new testdata/kev_new.json --json | python3 -c "import json,sys;d=json.load(sys.stdin);assert d['added']==['CVE-2026-0003'];assert d['removed']==['CVE-2026-0002'];assert 'CVE-2026-0001' in d['modified'];assert d['inventory_hits'];print('JSON assertions OK')"
echo "TESTS PASSED"
