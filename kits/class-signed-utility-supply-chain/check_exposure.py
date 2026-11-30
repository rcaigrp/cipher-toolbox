#!/usr/bin/env python3
"""Read-only check: flag Python/scheduled-task artifacts on this host."""
import os, sys

if "--help" in sys.argv or "-h" in sys.argv:
    print("Usage: check_exposure.py [--help]\nRead-only scan: python presence, cron entries, nonstandard python processes.")
    sys.exit(0)

findings = []
for p in ['/usr/bin/python3', '/usr/local/bin/python3']:
    if os.path.isfile(p):
        findings.append(f'python present: {p}')

# Look for scheduled tasks (Linux cron) — read-only
cron_dirs = ['/etc/cron.d', '/var/spool/cron']
for d in cron_dirs:
    if os.path.isdir(d):
        for f in os.listdir(d):
            findings.append(f'cron entry: {d}/{f}')

# Running processes whose binary is outside standard locations (best-effort, quick)
for pid in os.listdir('/proc'):
    if not pid.isdigit(): continue
    try:
        with open(f'/proc/{pid}/exe') as f:
            pass
        exe = os.readlink(f'/proc/{pid}/exe')
        if 'python' in exe and not exe.startswith(('/usr/','/opt/')):
            findings.append(f'nonstandard python process pid={pid} {exe}')
    except Exception:
        pass

for x in findings: print('-', x)
print(f'\ntotal findings: {len(findings)}')
