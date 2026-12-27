#!/usr/bin/env python3
"""Tests for triage.py. Runs offline: rules only (no LLM endpoint needed).

Run:  python3 test_triage.py
Exit 0 if all assertions pass.
"""

import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from triage import analyze, rule_scan  # noqa: E402

HERE = Path(__file__).parent
SAMPLES = HERE / "samples"

EXPECTATIONS = {
    # sample file: expected minimum risk, and rule ids that must fire
    "voiceclone_urgent_transfer.txt": ("HIGH", {"R-URGENCY", "R-MONEY", "R-VERIFY-SKIP", "R-CHANNEL", "R-SECRECY", "R-BIOMETRIC"}),
    "senior_official_smishing.txt": ("HIGH", {"R-CRED", "R-CHANNEL"}),
    "it_helpdesk_mfa_bypass.txt": ("HIGH", {"R-CRED", "R-MONEY"}),
    "benign_work_request.txt": ("LOW", set()),
    "benign_vendor_email.txt": ("MEDIUM", {"R-CONTACT-SWAP"}),
}

RISK_ORDER = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def check():
    """Run every assertion, printing PASS/FAIL. Returns the failure count."""
    failures = 0
    for name, (min_risk, required_ids) in EXPECTATIONS.items():
        text = (SAMPLES / name).read_text()
        report = analyze(text, name)
        got = {f["id"] for f in report["findings"]}
        ok_risk = RISK_ORDER[report["risk"]] >= RISK_ORDER[min_risk]
        ok_ids = required_ids <= got
        status = "PASS" if ok_risk and ok_ids else "FAIL"
        if status == "FAIL":
            failures += 1
            print(f"{status}: {name}: risk={report['risk']} (want >= {min_risk}), "
                  f"ids={sorted(got)} (want {sorted(required_ids)})")
        else:
            print(f"{status}: {name}: risk={report['risk']}, ids={sorted(got)}")

    # benign sample must not trigger actions beyond 'keep/verify' advice
    benign = analyze((SAMPLES / "benign_work_request.txt").read_text(), "benign")
    if any("HANG UP" in a for a in benign["actions"]):
        print("FAIL: benign sample got escalation actions")
        failures += 1

    # CLI end-to-end, exit codes
    rc = subprocess.run([sys.executable, str(HERE / "triage.py"),
                         str(SAMPLES / "voiceclone_urgent_transfer.txt")],
                        capture_output=True, text=True)
    if rc.returncode not in (1, 2):
        print(f"FAIL: CLI on malicious sample exit code {rc.returncode}, want 1 or 2")
        failures += 1
    rc2 = subprocess.run([sys.executable, str(HERE / "triage.py"),
                          str(SAMPLES / "benign_work_request.txt")],
                         capture_output=True, text=True)
    if rc2.returncode != 0:
        print(f"FAIL: CLI on benign sample exit code {rc2.returncode}, want 0")
        failures += 1
    rc2b = subprocess.run([sys.executable, str(HERE / "triage.py"),
                           str(SAMPLES / "benign_vendor_email.txt")],
                          capture_output=True, text=True)
    if rc2b.returncode != 1:
        print(f"FAIL: CLI on vendor sample exit code {rc2b.returncode}, want 1 (MEDIUM)")
        failures += 1
    rc3 = subprocess.run([sys.executable, str(HERE / "triage.py"), "--json",
                          str(SAMPLES / "it_helpdesk_mfa_bypass.txt")],
                         capture_output=True, text=True)
    try:
        json.loads(rc3.stdout)
        print("PASS: --json output parses")
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: --json output not valid JSON: {exc}")
        failures += 1

    # error paths must exit 3 (documented) with a clean message, not a traceback
    for label, argv in (("missing file", [str(HERE / "no_such_transcript.txt")]),
                        ("--dir on a file", ["--dir", str(SAMPLES / "benign_work_request.txt")])):
        rce = subprocess.run([sys.executable, str(HERE / "triage.py")] + argv,
                             capture_output=True, text=True)
        if rce.returncode != 3:
            print(f"FAIL: {label} exit code {rce.returncode}, want 3")
            failures += 1
        elif "Traceback" in rce.stderr:
            print(f"FAIL: {label} printed a traceback instead of an error message")
            failures += 1
        else:
            print(f"PASS: {label} exits 3 cleanly")

    # rule_scan unit check
    fs = {f["id"] for f in rule_scan("please read me the otp and wire the funds now, it is me, you know my voice, right now")}
    if {"R-CRED", "R-MONEY", "R-BIOMETRIC"} <= fs:
        print("PASS: rule_scan unit check")
    else:
        print(f"FAIL: rule_scan missed ids: {sorted(fs)}")
        failures += 1

    return failures


def main():
    failures = check()
    print(f"\n{'ALL TESTS PASSED' if not failures else str(failures) + ' FAILURE(S)'}")
    return 1 if failures else 0


class TriageTests(unittest.TestCase):
    """Same assertions, runnable via `python3 -m unittest` / unittest discovery."""

    def test_all(self):
        failures = check()
        self.assertEqual(failures, 0, f"{failures} check(s) failed; see output above")


if __name__ == "__main__":
    sys.exit(main())