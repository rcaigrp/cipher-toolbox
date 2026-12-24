#!/usr/bin/env python3
"""Tests for scan.py — run with: python3 -m unittest discover -s tests -v"""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCAN = os.path.join(ROOT, "scan.py")
SAMPLES = os.path.join(HERE, "samples")


def run(*args):
    return subprocess.run([sys.executable, SCAN, *args],
                          capture_output=True, text=True, timeout=60)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.clean_path = os.path.join(SAMPLES, "clean_checkout.html")
        self.bad_path = os.path.join(SAMPLES, "compromised_checkout.html")

    def test_help_works(self):
        r = run("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("usage", r.stdout.lower())

    def test_clean_sample_no_high_findings(self):
        r = run("--dir", SAMPLES)  # scans both; we check per-page results below
        self.assertEqual(r.returncode, 1, "combined scan should flag the bad page")
        out = json.loads(r.stdout)
        clean = next(p for p in out["pages"] if "clean" in p["url"])
        codes = {f["code"] for f in clean["findings"]}
        self.assertNotIn("NO-CSP", codes)
        self.assertNotIn("SCRIPT-NO-SRI", codes)
        self.assertNotIn("CSP-UNSAFE-INLINE", codes)
        high = [f for f in clean["findings"] if f["severity"] == "HIGH"]
        self.assertEqual(high, [], f"clean fixture produced HIGH findings: {high}")

    def test_compromised_sample_flags_high(self):
        r = run("--dir", SAMPLES)
        out = json.loads(r.stdout)
        bad = next(p for p in out["pages"] if "compromised" in p["url"])
        codes = {f["code"] for f in bad["findings"]}
        for expected in ("NO-CSP", "SCRIPT-NO-SRI", "TAG-MANAGER-PRESENT",
                         "HEUR-OBFUSCATION", "HEUR-KEYLOGGER", "HEUR-EXFIL-HOST-SHAPE",
                         "PAY-FIELDS-ON-PAGE", "INLINE-SCRIPT-PRESENT"):
            self.assertIn(expected, codes, f"missing finding {expected} on bad fixture")

    def test_detects_checkout_page(self):
        r = run("--dir", SAMPLES)
        out = json.loads(r.stdout)
        bad = next(p for p in out["pages"] if "compromised" in p["url"])
        self.assertTrue(bad["looks_like_checkout"])
        self.assertTrue(bad["pay_fields"])

    def test_exit_code_bad_dir(self):
        r = run("--dir", "/nonexistent-dir-xyz")
        self.assertEqual(r.returncode, 2)

    def test_offline_with_urls_refused(self):
        r = run("--offline", "https://example.com")
        self.assertEqual(r.returncode, 2)

    def test_no_args_prints_help(self):
        r = run()
        self.assertEqual(r.returncode, 2)

    def test_private_host_refused(self):
        r = run("http://10.0.0.1/x")
        self.assertEqual(r.returncode, 2)
        self.assertIn("refusing", r.stderr.lower())

    def test_json_output_written(self):
        with_run = run("--dir", SAMPLES, "--json", os.path.join(HERE, "_out.json"))
        self.assertIn(with_run.returncode, (0, 1))
        with open(os.path.join(HERE, "_out.json")) as f:
            data = json.load(f)
        self.assertEqual(data["pages_scanned"], 2)
        os.unlink(os.path.join(HERE, "_out.json"))


if __name__ == "__main__":
    unittest.main()