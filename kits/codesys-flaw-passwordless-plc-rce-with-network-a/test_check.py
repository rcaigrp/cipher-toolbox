#!/usr/bin/env python3
"""Small sample-data test for check_exposure.py helpers and mitigate dry-run."""
import importlib.util, subprocess, sys
spec = importlib.util.spec_from_file_location('cx', 'check_exposure.py')
cx = importlib.util.module_from_spec(spec); spec.loader.exec_module(cx)

assert cx.parse_ver('3.5.22.50') == (3,5,22,50)
assert cx.parse_ver('4.11.2') == (4,11,2,0)
assert cx.cmp_ver('3.5.22.50','3.5.22.49') == 1
assert cx.cmp_ver('4.10.0.0','4.11.0.0') == -1

out = subprocess.check_output(['python3','check_exposure.py'], text=True)
assert 'CODESYS exposure check' in out and 'VERDICT' in out
out = subprocess.check_output(['python3','mitigate.py'], text=True)
assert 'dry-run' in out.lower() or 'hardening' in out.lower()
out = subprocess.check_output(['sh','mitigate.sh'], text=True)
assert 'hardening' in out.lower()
print('ALL TESTS PASSED')
