#!/usr/bin/env python3
"""Self-test for AI Agent Identity Guard.

Runs rules-only (no LLM server, LLM_URL pointed at a dead port on purpose) over
the sample profiles in samples/ and asserts the expected verdict for each.
Exit code 0 = all pass, 1 = failures.
"""
import os
import sys
import glob

# Force "no model" mode: point at a port nothing listens on.
os.environ["LLM_URL"] = "http://127.0.0.1:9/v1"
os.environ["GUARD_TIMEOUT"] = "0.5"

import identity_guard as ig  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))

EXPECTED = {
    "benign-employee-account.json": "CLEAR",
    "benign-service-account.json": "CLEAR",
    "synthetic-kyc-account.json": "MALICIOUS",
    "impersonating-agent.json": "MALICIOUS",
}


def main():
    failures = 0
    total = 0
    for path in sorted(glob.glob(os.path.join(HERE, "samples", "*.json"))):
        name = os.path.basename(path)
        expected = EXPECTED.get(name)
        if expected is None:
            print(f"[skip] {name}: no expectation on file")
            continue
        total += 1
        prof = ig.load_profile(path)
        res = ig.triage(prof)
        ok = res["verdict"] == expected
        status = "PASS" if ok else "FAIL"
        if not ok:
            failures += 1
        print(f"[{status}] {name}: got {res['verdict']}, expected {expected} "
              f"(score {res['score']}, model_used={res['model_used']})")
        if res["model_used"]:
            print("  !! model should NOT have been used in rules-only mode")
            failures += 1
    print(f"\n{total - failures}/{total} profiles as expected")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
