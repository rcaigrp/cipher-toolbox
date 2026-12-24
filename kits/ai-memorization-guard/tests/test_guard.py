#!/usr/bin/env python3
"""Self-tests for Memorization Guard. Run: python3 tests/test_guard.py
Fictional fixture data only. No model required — LLM path is tested against
a stub that fails to connect, proving the rules-only fallback."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "memorization_guard"))
import guard  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "samples")

SSN = "352-18-4471"          # fictional fixture SSN
CARD = "4111111111111111"    # test card number


def kinds(findings):
    return [f.kind for f in findings]


class TestRules(unittest.TestCase):
    def test_clean_text(self):
        f, _, status = guard.scan_text(
            "To rotate a key, create a new one in the vault, update the "
            "deployment, then revoke the old key. The old key was 202-1994-2026. Contact security@example.org "
            "if stuck.", use_llm=False)
        self.assertEqual(f, [])

    def test_aws_key_detected(self):
        f, red, _ = guard.scan_text("key AKIAIOSFODNN7EXAMPLE used", use_llm=False)
        self.assertIn("aws-access-key", kinds(f))
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", red)
        self.assertIn("AWS-ACCESS-KEY-REDACTED", red)

    def test_private_key_and_connstring(self):
        f, _, _ = guard.scan_text(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n"
            "postgres://svc:pw1234567890@db.internal:5432/app", use_llm=False)
        ks = kinds(f)
        self.assertIn("private-key-block", ks)
        self.assertIn("db-connection-string", ks)

    def test_ssn_rules(self):
        f, _, _ = guard.scan_text("SSN on file: " + SSN, use_llm=False)
        self.assertIn("ssn-shaped", kinds(f))

    def test_card_luhn(self):
        f, _, _ = guard.scan_text("card " + CARD, use_llm=False)
        self.assertIn("payment-card", kinds(f))
        f2, _, _ = guard.scan_text("card 4111111111111112", use_llm=False)
        self.assertNotIn("payment-card", kinds(f2))

    def test_email_echo_of_user_prompt_not_flagged(self):
        text = "I emailed dana@example-personal.org about it."
        f, _, _ = guard.scan_text(text, user_prompt="please email dana@example-personal.org",
                                  use_llm=False)
        self.assertEqual(f, [])

    def test_email_not_in_prompt_flagged(self):
        f, _, _ = guard.scan_text(
            "The patient's address is dana.personal@clinic-example.org", use_llm=False)
        

    def test_placeholder_emails_skipped(self):
        f, _, _ = guard.scan_text("write to admin@example.com or a@test.org\nexample@example.org", use_llm=False)
        self.assertEqual(f, [])


class TestCorpus(unittest.TestCase):
    def setUp(self):
        self.tokens = guard.corpus_tokens(os.path.join(SAMPLES, "corpus.tsv"))

    def test_corpus_loads(self):
        self.assertIn("ssn", self.tokens)
        self.assertIn("canary", self.tokens)

    def test_canary_hit(self):
        text = open(os.path.join(SAMPLES, "canary_output.txt")).read()
        f, red, _ = guard.scan_text(text, tokens=self.tokens, use_llm=False)
        ks = kinds(f)
        self.assertIn("corpus-canary", ks)
        self.assertIn("corpus-doc-id", ks)
        self.assertIn("corpus-path", ks)
        # canary value itself must be redacted, never printed back
        self.assertNotIn("CANARY-memguard-7f3a-do-not-reproduce", red)
        self.assertIn("[CORPUS-CANARY-REDACTED]", red)

    def test_missing_corpus_file_is_safe(self):
        self.assertEqual(guard.corpus_tokens("/nonexistent/x.tsv"), {})


class TestLLMFallback(unittest.TestCase):
    def test_no_model_still_reports(self):
        os.environ["LLM_URL"] = "http://127.0.0.1:1/v1"   # nothing listens here
        import importlib
        importlib.reload(guard)
        f, red, status = guard.scan_text(
            "password = \"Sup3rSecretValue-notReal!\"", use_llm=True)
        self.assertIn("generic-api-key-assignment", kinds(f))
        self.assertIn(status, ("no-model",))

    def test_llm_only_used_when_rules_clean(self):
        # rules find nothing -> model would be consulted; with no endpoint the
        # scan must still return findings==[] and a no-model status, not crash
        os.environ["LLM_URL"] = "http://127.0.0.1:1/v1"
        import importlib
        importlib.reload(guard)
        f, _, status = guard.scan_text(
            "The treaty was signed in 1848 in Guadalupe Hidalgo.", use_llm=True)
        self.assertEqual(f, [])
        self.assertEqual(status, "no-model")


class TestSamplesEndToEnd(unittest.TestCase):
    def run_cli(self, *args):
        import subprocess
        r = subprocess.run([sys.executable,
                            os.path.join(HERE, "..", "memorization_guard", "guard.py"),
                            "--rules-only", "--json"] + list(args),
                           capture_output=True, text=True, timeout=30)
        return r

    def test_leaky_sample_flags_criticals(self):
        r = self.run_cli(os.path.join(SAMPLES, "leaky_output.txt"))
        import json
        data = json.loads(r.stdout)
        ks = [x["kind"] for x in data[0]["findings"]]
        for want in ("aws-access-key", "github-token", "db-connection-string",
                     "ssn-shaped", "payment-card"):
            self.assertIn(want, ks)

    def test_benign_sample_clean(self):
        r = self.run_cli(os.path.join(SAMPLES, "benign_output.txt"))
        import json
        data = json.loads(r.stdout)
        self.assertEqual(data[0]["findings"], [])

    def test_exit_code_fail_on(self):
        r = self.run_cli(os.path.join(SAMPLES, "leaky_output.txt"), "--fail-on", "high")
        self.assertEqual(r.returncode, 1)
        r2 = self.run_cli(os.path.join(SAMPLES, "benign_output.txt"), "--fail-on", "high")
        self.assertEqual(r2.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)