#!/usr/bin/env python3
"""Read-only TeamViewer exposure check for this machine."""
import shutil, subprocess, sys

if "--help" in sys.argv or "-h" in sys.argv:
    print("Usage: check_exposure.py [--help]\nRead-only TeamViewer exposure check. Exit 0 = clean, 2 = findings.")
    sys.exit(0)

def run(cmd):
    try:
        out = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, text=True)
        return out
    except Exception as e:
        return str(e)

findings = []

# packages
for cmd in ("dpkg -l 2>/dev/null | grep -i teamviewer", "rpm -qa 2>/dev/null | grep -i teamviewer"):
    try:
        out = subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, text=True)
        if out.strip():
            findings.append(f"package: {out.strip()}")
    except Exception:
        pass

for binary in ("teamviewer", "teamviewerd"):
    p = shutil.which(binary)
    if p:
        findings.append(f"binary: {p}")

# services
if shutil.which("systemctl"):
    try:
        out = subprocess.check_output("systemctl list-units --type=service --all 2>/dev/null | grep -i teamviewer", shell=True, stderr=subprocess.STDOUT, text=True)
        if out.strip(): findings.append(f"service: {out.strip()}")
    except Exception:
        pass

# listeners
if shutil.which("ss"):
    out = run("ss -tln 2>/dev/null")
    for line in out.splitlines():
        if ":5938" in line:
            findings.append(f"listener: {line.strip()}")

print("== TeamViewer exposure check (read-only) ==")
if findings:
    for f in findings: print("FINDING:", f)
    print("VERDICT: TeamViewer present or port 5938 open. Confirm fixed version per TV-2026-1017.")
    sys.exit(2)
print("OK: no TeamViewer found on this machine.")
