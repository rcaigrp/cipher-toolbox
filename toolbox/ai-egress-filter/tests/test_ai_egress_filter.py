#!/usr/bin/env python3
"""Tests for ai-egress-filter (fake credentials only — fictional test data)."""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
TOOL = os.path.join(HERE, "..", "ai_egress_filter.py")
SAMPLES = os.path.join(HERE, "..", "samples")
DIRTY = os.path.join(SAMPLES, "dirty_agent_output.md")
CLEAN = os.path.join(SAMPLES, "clean_agent_output.md")


def run(args, stdin_text=None):
    return subprocess.run([sys.executable, TOOL] + args,
                          input=stdin_text, capture_output=True, text=True)


def scan(text, **kw):
    import ai_egress_filter as m
    return m.scan_text(text, min_severity=kw.get("min_severity", "LOW"),
                       min_entropy=kw.get("min_entropy", 4.0))


class TestRules(unittest.TestCase):
    def test_dirty_sample_has_findings(self):
        with open(DIRTY, encoding="utf-8") as fh:
            findings = scan(fh.read())
        self.assertTrue(len(findings) >= 6,
                        f"expected >=6 findings, got {len(findings)}")
        rules = {f.rule for f in findings}
        for expected in ("aws-access-key-id", "github-token", "jwt",
                         "basic-auth-url", "password-assignment",
                         "high-entropy-token", "aws-secret-key-context"):
            self.assertIn(expected, rules, f"missing rule hit: {expected}")

    def test_clean_sample_is_clean(self):
        with open(CLEAN, encoding="utf-8") as fh:
            findings = scan(fh.read())
        # The clean sample has one short commit hash; anything else would be
        # a false positive we want to see.
        self.assertEqual([f.rule for f in findings], [],
                         f"false positives on clean sample: {findings}")

    def test_secrets_are_redacted_in_findings(self):
        secret = "ghp_" + "A1b2C3d4" * 5
        findings = scan(f"token: {secret}")
        self.assertTrue(any(f.rule == "github-token" for f in findings))
        for f in findings:
            self.assertNotIn(secret, f.redacted)
            self.assertIn("[REDACTED:", f.redacted)

    def test_private_key_block(self):
        findings = scan("-----BEGIN OPENSSH PRIVATE KEY-----")
        self.assertEqual([f.rule for f in findings], ["private-key-block"])

    def test_min_severity_filters_medium(self):
        findings = scan("db_password = hunter2fakepw\n", min_severity="HIGH")
        self.assertEqual(findings, [])

    def test_entropy_threshold_raises_on_noisy_input(self):
        text = "xK9mPq2vR7tL4wN8bY3cD6eF1hJ0kU5 stray token\n"
        low = scan(text, min_entropy=4.0)
        high = scan(text, min_entropy=5.5)
        self.assertIn("high-entropy-token", {f.rule for f in low})
        self.assertNotIn("high-entropy-token", {f.rule for f in high})

    def test_allowlist(self):
        import ai_egress_filter as m
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("AKIA.*\n# comment line\n")
            path = fh.name
        try:
            findings = m.scan_text("AKIAZ2222222222222Q3\n",
                                   allowlist=m.load_allowlist(path))
            self.assertEqual([f for f in findings if f.rule ==
                              "aws-access-key-id"], [])
        finally:
            os.unlink(path)

    def test_redact_text_output(self):
        import ai_egress_filter as m
        secret = "AKIAZ2222222222222Q3"
        out = m.redact_text(f"key: {secret} and more", None, 4.0)
        self.assertNotIn(secret, out)
        self.assertIn("[REDACTED:aws-access-key-id]", out)
        self.assertIn("and more", out)


class TestCLI(unittest.TestCase):
    def test_exit_code_dirty_is_1(self):
        r = run([DIRTY])
        self.assertEqual(r.returncode, 1)

    def test_exit_code_clean_is_0(self):
        r = run([CLEAN])
        self.assertEqual(r.returncode, 0)
        self.assertIn("0 finding(s)", r.stderr)

    def test_stdin_mode(self):
        r = run(["--stdin"], stdin_text="key AKIAZ2222222222222Q3\n")
        self.assertEqual(r.returncode, 1)
        self.assertIn("aws-access-key-id", r.stdout)

    def test_json_mode(self):
        r = run(["--json", DIRTY])
        self.assertEqual(r.returncode, 1)
        data = json.loads(r.stdout)
        self.assertGreater(data["total"], 0)
        first = next(iter(data["findings"].values()))[0]
        self.assertIn("rule", first)
        self.assertIn("redacted", first)

    def test_redact_mode_writes_safe_copy(self):
        r = run(["--redact", DIRTY])
        self.assertNotIn("AKIAZ2222222222222Q3", r.stdout)
        self.assertIn("[REDACTED:", r.stdout)
        # non-secret text survives
        self.assertIn("PR description drafted by the coding agent", r.stdout)

    def test_missing_file_exit_2(self):
        r = run(["/nonexistent/file.txt"])
        self.assertEqual(r.returncode, 2)

    def test_no_args_is_error(self):
        r = run([])
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("usage", r.stderr.lower())

    def test_min_severity_high_on_dirty(self):
        # dirty sample has HIGH/CRITICAL findings, so still exit 1
        r = run(["--min-severity", "HIGH", DIRTY])
        self.assertEqual(r.returncode, 1)
        self.assertNotIn("MEDIUM [password-assignment]", r.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)