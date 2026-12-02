import json, subprocess, sys
for name, expect in [('benign.txt','low'),('malicious.txt','high')]:
    out = subprocess.check_output([sys.executable, 'triage.py', f'samples/{name}'], text=True)
    res = json.loads(out)
    assert res['severity_hint'] in ('low','medium','high','critical')
    print(name, '->', res.get('severity_hint'), '| findings:', len(res.get('findings',[])))

# malicious sample must trigger high-weight exploit signals and end critical/high
out = subprocess.check_output([sys.executable, 'triage.py', 'samples/malicious.txt'], text=True)
res = json.loads(out)
labels = {f['signal'] for f in res.get('findings', [])}
assert res['severity_hint'] in ('high','critical'), res
assert 'public exploit/PoC' in labels and 'used in the wild' in labels and 'no patch / unpatched' in labels, labels

# help must work
subprocess.check_output([sys.executable, 'triage.py', '--help'], text=True)
print('ok')
