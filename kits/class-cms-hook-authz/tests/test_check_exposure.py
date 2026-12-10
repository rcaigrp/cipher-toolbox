#!/usr/bin/env python3
"""Tests for check_exposure.py.

Expectations (defensive fixtures only, fake data):
  1. vulnerable-plugin (nonce-only nopriv handler)   -> exit 1, HIGH finding,
     nopriv handler named, nonce-as-authz smell named
  2. safe-plugin (capability checks everywhere)      -> exit 0, clean
  3. mixed-plugin (one good handler + one nopriv)    -> exit 1, flagged (MEDIUM,
     file has a cap check elsewhere but the nopriv handler must be reviewed)
  4. tmp REST route with permission_callback
     '__return_true'                                 -> exit 1, HIGH, __return_true named
"""
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).parent
SCRIPT = HERE.parent / "check_exposure.py"


def run(target):
    r = subprocess.run([sys.executable, str(SCRIPT), str(target), "--json"],
                       capture_output=True, text=True)
    return r.returncode, r.stdout


def main():
    fails = []

    # 1. vulnerable fixture
    rc, out = run(HERE / "fixtures" / "vulnerable-plugin")
    if rc != 1:
        fails.append(f"vulnerable: expected exit 1, got {rc}")
    if '"HIGH"' not in out:
        fails.append("vulnerable: no HIGH finding")
    if "pp_delete_avatars" not in out:
        fails.append("vulnerable: nopriv handler not named")
    if "nonce-as-authz" not in out:
        fails.append("vulnerable: nonce-as-authz smell not reported")

    # 2. safe fixture
    rc, out = run(HERE / "fixtures" / "safe-plugin")
    if rc != 0:
        fails.append(f"safe: expected exit 0, got {rc}\n{out}")
    if out.strip() and '"findings": []' not in out:
        fails.append("safe: unexpected findings")

    # 3. mixed fixture
    rc, out = run(HERE / "fixtures" / "mixed-plugin")
    if rc != 1:
        fails.append(f"mixed: expected exit 1, got {rc}")
    if "mixed_fake_export" not in out:
        fails.append("mixed: nopriv handler not named")

    # 4. REST __return_true
    with tempfile.TemporaryDirectory() as td:
        Path(td, "rest.php").write_text(
            "<?php\n"
            "register_rest_route('x/v1','/kill', array(\n"
            "  'methods'=>'POST',\n"
            "  'callback'=>'x_kill',\n"
            "  'permission_callback'=>'__return_true',\n"
            "));\n"
            "function x_kill(){ wp_delete_attachment(1, true); }\n",
            encoding="utf-8")
        rc, out = run(td)
        if rc != 1 or '"HIGH"' not in out or "__return_true" not in out:
            fails.append(f"rest __return_true: expected HIGH, got rc={rc}")

    if fails:
        for f in fails:
            print("FAIL", f)
        return 1
    print("PASS: 4/4 fixture checks")
    return 0


if __name__ == "__main__":
    sys.exit(main())