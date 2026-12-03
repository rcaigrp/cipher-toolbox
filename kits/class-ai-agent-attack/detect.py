#!/usr/bin/env python3
"""Read-only exposure check: class-wide (autonomous-AI-attack surface) self-check."""
import os, subprocess, shutil, sys

findings=[]

def add(sev, msg): findings.append((sev,msg))

# 1. Repos in folder with git history -> secret scan surface
for root, dirs, files in os.walk('.'):
    if '.git' in dirs:
        add('info', f'git repo with history present: {root} (run gitleaks/trufflehog)')

# 2. Secrets-like patterns in tracked files
import re
for root, dirs, files in os.walk('.'):
    dirs[:] = [d for d in dirs if d not in ('.git','node_modules','.venv','venv','dist','build')]
    for f in files:
        p=os.path.join(root,f)
        try:
            with open(p,'rb') as fh: data=fh.read(200000)
            if re.search(rb'AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|sk-[A-Za-z0-9]{20,}|-----BEGIN (RSA|OPENSSH|EC) PRIVATE KEY-----', data):
                add('high', f'possible secret material in {p} — remove and rotate')
        except Exception: pass

# 3. Open ports / listening services exposed (own machine)
try:
    out=subprocess.check_output(['ss','-tlnp'], text=True)
    for line in out.splitlines():
        if 'LISTEN' in line and ('0.0.0.0' in line or ':::' in line):
            add('medium', f'serving on all interfaces: {line.strip()}')
except Exception as e:
    add('info', f'could not enumerate listeners: {e}')

# 4. Docker running (often internet-adjacent)
if shutil.which('docker'):
    try:
        out=subprocess.check_output(['docker','ps','-a','--format','{{.Names}} {{.Ports}}'], text=True)
        add('info', f'docker running: {out.strip()[:500]}')
    except Exception: pass

print('=== Autonomous AI-attack surface check ===')
for sev,msg in findings: print(f'[{sev.upper():6}] {msg}')
print(f'total findings: {len(findings)}')
sys.exit(0)
