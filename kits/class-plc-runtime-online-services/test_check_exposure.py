#!/usr/bin/env python3
import subprocess
r = subprocess.run(['./check_exposure.py'], capture_output=True, text=True)
assert r.returncode == 0, r.stderr
for s in ['listening ports', 'PLC/runtime-like processes', 'notes']:
    assert s in r.stdout, s
r2 = subprocess.run(['./check_exposure.py', '--help'], capture_output=True, text=True)
assert r2.returncode == 0 and 'Usage' in r2.stdout
print('test_check_exposure: OK')
