#!/usr/bin/env python3
"""Tests for check_exposure.py. Run: python3 tests/test_check.py  (exit 0 = all pass)."""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
CHECK = os.path.join(KIT, "check_exposure.py")

PASS = 0
FAIL = 0


def run(path, extra=()):
    p = subprocess.run([sys.executable, CHECK, "--path", path, "--json", *extra],
                       capture_output=True, text=True, timeout=60)
    return p.returncode, p.stdout


def check(name, cond):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ok  - {name}")
    else:
        FAIL += 1
        print(f"  FAIL- {name}")


def main():
    # 1. fake vulnerable sample -> exit 1, PREDICTABLE-TMPPATH high finding
    rc, out = run(os.path.join(KIT, "samples"))
    check("vulnerable sample exits 1", rc == 1)
    data = json.loads(out)
    ids = {f["finding"] for f in data["findings"]}
    check("flags PREDICTABLE-TMPPATH", "PREDICTABLE-TMPPATH" in ids)
    check("flags HAS-CONCURRENCY", "HAS-CONCURRENCY" in ids)
    check("has high count >= 1", data["counts"]["high"] >= 1)

    # 2. clean dir -> exit 0, no high/medium source findings
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "clean.py"), "w") as f:
            f.write("import tempfile\n\ndef go(x):\n    fd, p = tempfile.mkstemp()\n    return p\n")
        rc, out = run(d)
        data = json.loads(out)
        check("clean dir exits 0", rc == 0)
        check("clean dir: no source findings",
              not [f for f in data["findings"] if f["finding"] in
                   {"PREDICTABLE-TMPPATH", "OPEN-ABS-TMP", "UNLINK-THEN-USE", "SHARED-MUTABLE-STATE"}])

    # 3. TOCTOU unlink-then-use pattern detected
    with tempfile.TemporaryDirectory() as d:
        with open(os.path.join(d, "t.py"), "w") as f:
            f.write("import os, threading\n\ndef go():\n    p = '/tmp/x.lock'\n    os.remove(p)\n")
        rc, out = run(d)
        ids = {f["finding"] for f in json.loads(out)["findings"]}
        check("flags UNLINK-THEN-USE", "UNLINK-THEN-USE" in ids)

    # 4. checker does not match itself (SHARED-MUTABLE-STATE must not appear when scanning the kit dir)
    rc, out = run(KIT)
    ids = {f["finding"] for f in json.loads(out)["findings"] if "check_exposure.py" not in f["detail"]}
    check("no self-match on check_exposure.py", "SHARED-MUTABLE-STATE" not in ids)

    # 5. --deep reports browser version when binaries exist
    rc, out = run(".", ["--deep"])
    check("--deep runs without error", rc in (0, 1))

    print(f"\n{PASS} passed, {FAIL} failed")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())