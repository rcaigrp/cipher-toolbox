#!/usr/bin/env python3
"""Read-only exposure check for header-spoof-auth class.
Checks: running local processes listening on ports, and config files
containing skip-auth/forwarding-header patterns. No network scanning."""
import os, re, subprocess, json, argparse

def run(cmd):
    try:
        return subprocess.check_output(cmd, text=True, stderr=subprocess.STDOUT)
    except Exception as e:
        return str(e)

parser = argparse.ArgumentParser(description='Read-only exposure check for header-spoof-auth class.')
parser.add_argument('--scan-dir', action='append', help='extra config directory to scan (repeatable)')
args = parser.parse_args()

findings = []
# 1. Listening ports (local)
try:
    lines = run(['ss','-tlnp']).splitlines()
    for ln in lines[1:]:
        if ln.strip():
            findings.append({'type':'listening_port','detail':ln.strip()})
except Exception as e:
    findings.append({'type':'error','detail':str(e)})

# 2. Config-file regex scan (read-only)
pat = re.compile(r'(X-Forwarded-Uri|X-Original-URL|skip-auth|skip_auth|reverse-proxy|Forwarded)', re.I)
scan_dirs = ['/etc/nginx','/etc/apache2','/usr/local/etc','/etc/caddy'] + (args.scan_dir or [])
for d in scan_dirs:
    if not os.path.isdir(d): continue
    for root, _, files in os.walk(d):
        for f in files:
            p = os.path.join(root, f)
            try:
                with open(p, errors='ignore') as fh: txt = fh.read()
                if pat.search(txt):
                    findings.append({'type':'config_hit','file':p})
            except Exception: pass

print(json.dumps({'findings':findings,'count':len(findings)}, indent=2))
