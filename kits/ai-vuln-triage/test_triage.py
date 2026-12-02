import json, subprocess, sys
for name, expect in [('benign.txt','low'),('malicious.txt','high')]:
    out = subprocess.check_output([sys.executable, 'triage.py', f'samples/{name}'], text=True)
    res = json.loads(out)
    assert res['severity_hint'] in ('low','medium','high','critical')
    print(name, '->', res.get('severity_hint'), '| findings:', len(res.get('findings',[])))
print('ok')
