#!/usr/bin/env python3
"""Read-only exposure check for this machine (CODESYS online-service)."""
import os, re, subprocess, sys

FIXED_WIN = "3.5.22.50"
FIXED_VIS = "4.11.0.0"
FIXED_LINUX = "4.24.0.0"
PORTS = (850, 851, 852)

def banner(): print("="*64); print("CODESYS exposure check — THIS machine only (read-only)"); print("="*64)

def parse_ver(s):
    m = re.search(r'(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?', s)
    if not m: return None
    parts = [int(x) for x in m.groups() if x is not None]
    parts += [0]*(4-len(parts))
    return tuple(parts)

def cmp_ver(a, b):
    a, b = parse_ver(a), parse_ver(b)
    if a is None or b is None: return None
    return (a > b) - (a < b)

def check_processes():
    print("\n[1] CODESYS process/service presence")
    try:
        out = subprocess.check_output(['pgrep','-af','codesys'], text=True)
        lines = [l for l in out.splitlines()
                 if 'check_exposure.py' not in l and not l.lstrip().startswith('bash')]
        print('\n'.join(lines) if lines else '  no CODESYS processes found')
    except subprocess.CalledProcessError:
        print("  no CODESYS processes found")

def check_ports():
    print("\n[2] Listening online-service ports (850/851/852)")
    try:
        out = subprocess.check_output(['ss','-tlnp'], text=True)
        hits=[]
        for line in out.splitlines():
            for p in PORTS:
                if re.search(r':%d\b' % p, line): hits.append(line.strip())
        if hits:
            for h in hits: print("  ", h)
            print("  !! exposure to check: confirm listeners are trusted and firewalled")
        else:
            print("  none listening")
    except Exception as e:
        print("  ss unavailable:", e)

def check_versions():
    print("\n[3] CODESYS version signals")
    found=False
    for path in ['/usr/local/codesys','/opt/codesys','/opt/CODESYS']:
        if os.path.isdir(path):
            print("  found dir:", path)
            found=True
    if not found:
        print("  no CODESYS install dirs found on this machine")
    print("  fixed Windows/Control target:", FIXED_WIN, "| Visualization:", FIXED_VIS, "| Linux target:", FIXED_LINUX)

def verdict():
    print("\n"+"="*64)
    print("VERDICT: If any online-service port is listening, confirm it is firewalled to")
    print("trusted systems only. There is no local CODESYS install on most hosts;")
    print("do NOT expose runtimes to untrusted networks.")
    print("="*64)

if __name__ == '__main__':
    banner(); check_processes(); check_ports(); check_versions(); verdict()
