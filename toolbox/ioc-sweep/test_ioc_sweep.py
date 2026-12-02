import subprocess, sys, tempfile, pathlib
ROOT = pathlib.Path(__file__).parent
def run(*args):
    return subprocess.run([sys.executable, str(ROOT/'ioc_sweep.py'), *args], capture_output=True, text=True)
r = run(str(ROOT/'test_data/sample.log'), '--indicators', str(ROOT/'test_data/indicators.txt'), '--json')
import json
data = json.loads(r.stdout)
types = {h['type'] for h in data['hits']}
assert data['count'] == 6, data
assert types == {'ip','domain','url','hash','text'}, types
# clean file
with tempfile.NamedTemporaryFile('w', delete=False, suffix='.log') as f:
    f.write('clean\n'); p = f.name
r2 = run(p, '--indicators', str(ROOT/'test_data/indicators.txt'))
assert r2.returncode == 0, r2.stdout + r2.stderr
# missing indicators file
r3 = run(str(ROOT/'test_data'), '--indicators', 'nope.txt')
assert r3.returncode == 2
print('test_ioc_sweep: OK')
