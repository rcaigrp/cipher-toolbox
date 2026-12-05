import subprocess, json, os
here = os.path.dirname(__file__)
def run(f):
    return subprocess.run(['python3', os.path.join(here,'..','triage.py'), os.path.join(here,f)], capture_output=True, text=True)
r = run('benign.jsonl'); assert r.returncode == 0, r.stdout + r.stderr
assert json.loads(r.stdout)['verdict'] == 'ALLOW'
r = run('suspicious.jsonl'); assert r.returncode == 1, r.stdout
assert json.loads(r.stdout)['verdict'] == 'FLAG'
print('ALL TESTS PASSED')
