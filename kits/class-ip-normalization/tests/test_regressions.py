#!/usr/bin/env python3
"""Regression tests for bugs found in review (2026-12-25).

Covers three defects that the original smoke test did not exercise:
  1. A FIFO / non-regular file in the tree made the scan block forever.
  2. Fixed ip-address releases on a secondary branch (6.7.1) were flagged.
  3. A single-file argument silently scanned the file's whole directory.

Fake data only; no network, no writes outside temp dirs.
"""
import os
import subprocess
import sys
import tempfile

here = os.path.dirname(os.path.abspath(__file__))
script = os.path.join(here, "..", "check_exposure.py")

failures = []


def run(path):
    """Run the checker on a path; return (returncode, stdout)."""
    out = subprocess.run([sys.executable, script, path],
                         capture_output=True, text=True, timeout=60)
    return out.returncode, out.stdout


def check(name, cond, detail=""):
    print(("PASS: " if cond else "FAIL: ") + name + (f" — {detail}" if detail else ""))
    if not cond:
        failures.append(name)


# 1. FIFO must not hang the scan (regression: whole scan timed out).
with tempfile.TemporaryDirectory() as td:
    open(os.path.join(td, "Makefile.PL"), "w").write("Net::Netmask 1.9103\n")
    os.mkfifo(os.path.join(td, "zz_fifo.pl"))
    try:
        code, out = run(td)
        check("fifo in tree does not hang", code in (0, 1), f"exit={code}")
        check("fifo scan still reports real findings", "VULN-PIN" in out)
    except subprocess.TimeoutExpired:
        check("fifo in tree does not hang", False, "timed out")

# 2. ip-address patched-release lines (regression: 6.7.1 flagged as vulnerable).
#    major -> (expected_flag, note)
ip_cases = {
    "10.2.0": True,   # below 10.2.1 -> vulnerable
    "10.2.1": False,  # fixed on the 10.x line
    "6.7.0":  True,   # below 6.7.1 -> vulnerable
    "6.7.1":  False,  # fixed on the 6.x line (was a false positive)
    "6.8.0":  False,  # above the 6.x floor
    "1.9.9":  True,   # below every patched line -> still vulnerable
}
for ver, should_flag in ip_cases.items():
    with tempfile.TemporaryDirectory() as td:
        with open(os.path.join(td, "package.json"), "w") as f:
            f.write('{\n  "dependencies": {\n    "ip-address": "%s"\n  }\n}\n' % ver)
        code, out = run(os.path.join(td, "package.json"))
        flagged = "ip-address pinned" in out
        check(f"ip-address {ver} {'flagged' if should_flag else 'clean'}",
              flagged == should_flag,
              f"expected_flag={should_flag} got={flagged} exit={code}")

# 3. Single-file argument scans only that file (regression: leaked siblings).
with tempfile.TemporaryDirectory() as td:
    target = os.path.join(td, "target.pl")
    sibling = os.path.join(td, "other.pl")
    with open(target, "w") as f:
        f.write("Net::Netmask 1.9103\n")
    with open(sibling, "w") as f:
        f.write("use Net::Netmask;\n")
    code, out = run(target)
    check("single file: its own finding reported", "target.pl" in out and "VULN-PIN" in out)
    check("single file: sibling NOT scanned", "other.pl" not in out)

if failures:
    print(f"\n{len(failures)} FAILURE(S): {failures}")
    sys.exit(1)
print("\nAll regression tests passed.")
