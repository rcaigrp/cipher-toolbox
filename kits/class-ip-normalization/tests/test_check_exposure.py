#!/usr/bin/env python3
"""Smoke test for check_exposure.py using the fixtures/ directory (fake data)."""
import subprocess, sys, os

here = os.path.dirname(os.path.abspath(__file__))
script = os.path.join(here, "..", "check_exposure.py")
fixtures = os.path.join(here, "fixtures")

out = subprocess.run([sys.executable, script, fixtures], capture_output=True, text=True)
print(out.stdout)
print(out.stderr, file=sys.stderr)

expect = [
    ("VULN-PIN", "Net-Netmask"),
    ("VULN-PIN", "ip-address"),
    ("CODE-PATTERN", "Net::Netmask"),
    ("IP-LIST-CONFIG", "IP allow/deny list"),
    ("NONCANON-IP", "leading-zero"),
]
flat = out.stdout
missing = [e for e in expect if not any(e[0] in l and e[1] in l for l in flat.splitlines())]
if missing or out.returncode != 1:
    print(f"FAIL: exit={out.returncode}, missing={missing}")
    sys.exit(1)
print("PASS: fixtures produced expected findings and exit code 1")

# clean-directory case must exit 0
import tempfile
with tempfile.TemporaryDirectory() as td:
    out2 = subprocess.run([sys.executable, script, td], capture_output=True, text=True)
    if out2.returncode != 0:
        print(f"FAIL: clean dir exit={out2.returncode}\n{out2.stdout}")
        sys.exit(1)
print("PASS: clean directory exits 0")
