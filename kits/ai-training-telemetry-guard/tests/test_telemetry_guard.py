#!/usr/bin/env python3
"""Tests for telemetry_guard (rules-only; no model needed)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
SCAN = os.path.join(KIT, "telemetry_guard", "scan.py")
SAMPLES = os.path.join(KIT, "samples")
PY = sys.executable


def run(args, **kw):
    return subprocess.run([PY, SCAN, "--rules-only"] + args,
                          capture_output=True, text=True, timeout=60, **kw)


class TelemetryGuardTests(unittest.TestCase):
    def test_benign_dataset_clean(self):
        r = run(["dataset-audit", os.path.join(SAMPLES, "benign.jsonl")])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("0 finding", r.stdout)

    def test_benign_log_clean(self):
        r = run(["scan", os.path.join(SAMPLES, "benign.log")])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_leaky_dataset_flagged(self):
        r = run(["dataset-audit", os.path.join(SAMPLES, "leaky.jsonl"), "--json"])
        self.assertIn(r.returncode, (1, 2), r.stdout + r.stderr)
        data = json.loads(r.stdout)
        rules = {f["rule"] for f in data["findings"]}
        for expected in ("aws-access-key", "password-assignment",
                         "connection-string-pw", "ssn", "us-credit-card",
                         "email", "us-phone", "canary-token", "stripe-secret-key",
                         "basic-auth-url", "github-token"):
            self.assertIn(expected, rules, f"missing rule hit: {expected}\n{r.stdout}")

    def test_dirty_config_flagged(self):
        r = run(["scan", os.path.join(SAMPLES, "dirty_config.toml"), "--json"])
        self.assertIn(r.returncode, (1, 2))
        data = json.loads(r.stdout)
        rules = {f["rule"] for f in data["findings"]}
        self.assertIn("password-assignment", rules)
        self.assertIn("aws-access-key", rules)

    def test_redaction_hides_full_value(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("aws_key=AKIAIOSFODNN7EXAMPLE\n")
            p = f.name
        try:
            r = run(["scan", p, "--json"])
            out = r.stdout
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", out, "raw secret leaked into report")
        finally:
            os.unlink(p)

    def test_credit_card_luhn_gate(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
            f.write("ref 1234 5678 9012 3456 nothing\n")  # fails Luhn
            p = f.name
        try:
            r = run(["scan", p])
            self.assertEqual(r.returncode, 0, r.stdout)
        finally:
            os.unlink(p)

    def test_exit_code_2_on_critical(self):
        r = run(["scan", os.path.join(SAMPLES, "leaky.jsonl")])
        self.assertEqual(r.returncode, 2)

    def test_missing_path_exit_3(self):
        r = run(["scan", "/nonexistent/path/xyz"])
        self.assertEqual(r.returncode, 3)

    def test_llm_unreachable_still_works(self):
        os.environ.pop("LLM_URL", None)
        r = subprocess.run(
            [PY, SCAN, "scan", os.path.join(SAMPLES, "leaky.jsonl")],
            capture_output=True, text=True, timeout=60,
            env={**os.environ, "LLM_URL": "http://127.0.0.1:9/v1"})
        self.assertEqual(r.returncode, 2)  # rules still authoritative


if __name__ == "__main__":
    unittest.main(verbosity=2)
