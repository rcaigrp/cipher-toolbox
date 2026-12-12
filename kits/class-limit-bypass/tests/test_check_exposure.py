#!/usr/bin/env python3
"""Tests for check_exposure.py. Run: python3 tests/test_check_exposure.py
Uses only the local tests/ fixtures. Expects: risky sample -> findings with exit 1,
benign sample -> clean with exit 0."""
import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE.parent / "check_exposure.py"

def run(directory):
    return subprocess.run([sys.executable, str(SCRIPT), str(directory), "--json"],
                          capture_output=True, text=True)

def main():
    failures = []

    # 1. risky fixture: should exit 1 and flag the decompression call unguarded
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "risky.py").write_text((HERE / "risky_unguarded.py").read_text())
        r = run(td)
        if r.returncode != 1:
            failures.append(f"risky: expected exit 1, got {r.returncode}")
        else:
            out = json.loads(r.stdout)
            kinds = [f["kind"] for f in out["findings"]]
            if "decompression call" not in kinds:
                failures.append(f"risky: decompression call not flagged: {kinds}")
            if not any(f["kind"] == "decompression call" and not f["guard_found_nearby"]
                       for f in out["findings"]):
                failures.append("risky: decompression call not marked NO GUARD")

    # 2. benign fixture: should exit 0
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "benign.py").write_text((HERE / "benign_guarded.py").read_text())
        r = run(td)
        if r.returncode != 0:
            failures.append(f"benign: expected exit 0, got {r.returncode}; stderr={r.stderr[:200]}")

    # 3. bad arg: exit 2
    r = run("/nonexistent/path/xyz")
    if r.returncode != 2:
        failures.append(f"bad path: expected exit 2, got {r.returncode}")

    if failures:
        print("FAIL")
        for f in failures:
            print(" -", f)
        return 1
    print("PASS: 3/3 checks (risky flagged exit 1, benign clean exit 0, bad path exit 2)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
