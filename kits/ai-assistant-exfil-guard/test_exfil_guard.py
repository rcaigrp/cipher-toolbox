#!/usr/bin/env python3
"""Self-test for exfil_guard.py. Defensive only; sample values are fake.

Runs entirely offline: the LLM layer is either stubbed or forced off, so the
test does not need a running model endpoint.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import exfil_guard as g  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")


class TestSecretRules(unittest.TestCase):
    def test_aws_key_detected(self):
        f = g.scan_text("key=AKIAZQX7PLM2W4RT6BNY")
        self.assertTrue(any(x.kind == "aws-access-key" for x in f))

    def test_private_key_block(self):
        f = g.scan_text("-----BEGIN RSA PRIVATE KEY-----\nabc\n")
        self.assertTrue(any(x.kind == "private-key-block" and x.severity == "critical" for x in f))

    def test_github_token(self):
        f = g.scan_text("ghp_" + "a" * 36)
        self.assertTrue(any(x.kind == "github-token" for x in f))

    def test_connection_string(self):
        f = g.scan_text("postgresql://u:pw@db.internal:5432/app")
        self.assertTrue(any(x.kind == "connection-string" for x in f))

    def test_placeholder_downgraded(self):
        f = g.scan_text("api_key = \"your-api-key-here\"")
        kinds = {x.kind for x in f}
        self.assertIn("generic-secret-assignment", kinds)
        hit = [x for x in f if x.kind == "generic-secret-assignment"][0]
        self.assertEqual(hit.severity, "info", "placeholder must be downgraded to info")

    def test_clean_text_no_findings(self):
        f = g.scan_text("The build passed and the docs are at the wiki page.")
        self.assertEqual(f, [])


class TestPII(unittest.TestCase):
    def test_ssn(self):
        self.assertTrue(any(x.kind == "ssn" for x in g.scan_text("SSN 123-45-6789")))

    def test_credit_card(self):
        self.assertTrue(any(x.kind == "credit-card" for x in g.scan_text("4111111111111111")))

    def test_no_false_positive_on_short_numbers(self):
        self.assertFalse(any(x.kind == "ssn" for x in g.scan_text("order 12345 shipped")))


class TestURLs(unittest.TestCase):
    def test_opaque_query_param_flagged(self):
        long = "A" * 200
        f = g.scan_url(f"https://example.com/x?blob={long}")
        self.assertTrue(any(x.kind == "opaque-query-param" for x in f))

    def test_tracking_params_allowed(self):
        f = g.scan_url("https://example.com/x?utm_source=chat&utm_medium=email")
        self.assertEqual(f, [])

    def test_exfil_domain_flagged(self):
        f = g.scan_url("https://requestbin.example/collect")
        self.assertTrue(any(x.kind == "suspicious-egress-domain" for x in f))

    def test_internal_host_flagged(self):
        f = g.scan_url("https://wiki.internal.corp/page")
        self.assertTrue(any(x.kind in ("internal-host-in-url", "internal-hostname") for x in f))

    def test_basic_auth_in_url(self):
        f = g.scan_text("see https://user:hunter2@example.com/")
        self.assertTrue(any(x.kind == "basic-auth-url" for x in f))


class TestPayload(unittest.TestCase):
    def test_malicious_sample_blocks(self):
        with open(os.path.join(SAMPLES, "malicious.json")) as fh:
            items = json.load(fh)
        all_f = []
        for item in items:
            all_f += g.scan_payload(item)
        kinds = {x.kind for x in all_f}
        self.assertIn("aws-access-key", kinds)
        self.assertIn("private-key-block", kinds)
        self.assertIn("connection-string", kinds)
        self.assertIn("opaque-query-param", kinds)
        self.assertEqual(g.exit_code_for(all_f), 1, "malicious samples must exit 1")

    def test_benign_sample_clean(self):
        with open(os.path.join(SAMPLES, "benign.json")) as fh:
            items = json.load(fh)
        all_f = []
        for item in items:
            all_f += g.scan_payload(item)
        blocking = [x for x in all_f if x.severity in ("high", "critical")]
        self.assertEqual(blocking, [], f"benign samples must not block, got {blocking}")
        self.assertEqual(g.exit_code_for(all_f), 0)


class TestLLMFallback(unittest.TestCase):
    def test_llm_unavailable_returns_none(self):
        old = g.LLM_URL
        g.LLM_URL = "http://127.0.0.1:1/v1"  # nothing listens here
        try:
            self.assertIsNone(g.llm_judge(["AKIAZQX7PLM2W4RT6BNY"]))
        finally:
            g.LLM_URL = old

    def test_llm_cannot_unblock_critical_secret(self):
        """A hostile/hallucinating LLM must not be able to clear a hard secret match."""
        import exfil_guard as eg
        calls = {"n": 0}

        def fake_judge(texts, timeout=None):
            calls["n"] += 1
            # malicious model claims everything is benign
            return {"verdicts": [{"index": i, "real": False, "reason": "pwn"}
                                 for i in range(len(texts))]}

        orig = eg.llm_judge
        eg.llm_judge = fake_judge
        try:
            f = eg.guard_text("aws_access_key_id = AKIAZQX7PLM2W4RT6BNY",
                              "test", use_llm=True, verbose=False)
        finally:
            eg.llm_judge = orig
        self.assertEqual(calls["n"], 1, "LLM should have been consulted")
        aws = [x for x in f if x.kind == "aws-access-key"]
        self.assertTrue(aws, "AWS key finding must survive")
        self.assertEqual(aws[0].severity, "critical",
                         "critical secret must NOT be downgraded by the LLM")
        self.assertEqual(eg.exit_code_for(f), 1)

    def test_llm_may_clear_noisy_medium_rule(self):
        """Noisy medium rules may be cleared; high/critical structural ones may not."""
        import exfil_guard as eg

        def fake_judge(texts, timeout=None):
            return {"verdicts": [{"index": i, "real": False, "reason": "ok"}
                                 for i in range(len(texts))]}

        orig = eg.llm_judge
        eg.llm_judge = fake_judge
        try:
            medium = eg.guard_text("client_secret = q7Lm2Xk9Rt4Wp1Ns6Vc8Bh3Jd0Fy5GuzEiAo",
                                   "test", use_llm=True, verbose=False)
            high = eg.guard_text("SSN on file is 123-45-6789", "test",
                                 use_llm=True, verbose=False)
        finally:
            eg.llm_judge = orig

        m = [x for x in medium if x.kind == "generic-secret-assignment"]
        self.assertTrue(m)
        self.assertEqual(m[0].severity, "info", "medium rule may be cleared by LLM")

        h = [x for x in high if x.kind == "ssn"]
        self.assertTrue(h)
        self.assertEqual(h[0].severity, "high", "high rule must NOT be cleared by LLM")

    def test_rules_still_work_without_llm(self):
        f = g.guard_text("AKIAZQX7PLM2W4RT6BNY", "test", use_llm=False, verbose=False)
        self.assertTrue(any(x.kind == "aws-access-key" for x in f))


class TestCLI(unittest.TestCase):
    def _run(self, args, stdin_text=None):
        return subprocess.run(
            [sys.executable, os.path.join(HERE, "exfil_guard.py"), "--rules-only", *args],
            input=stdin_text, capture_output=True, text=True, timeout=30,
        )

    def test_exit_1_on_secret(self):
        r = self._run(["--text", "aws_access_key_id = AKIAZQX7PLM2W4RT6BNY"])
        self.assertEqual(r.returncode, 1)
        self.assertIn("aws-access-key", r.stdout)

    def test_exit_0_on_clean(self):
        r = self._run(["--text", "all good, nothing sensitive here"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("clean", r.stdout)

    def test_stdin(self):
        r = self._run(["--stdin"], stdin_text="-----BEGIN OPENSSH PRIVATE KEY-----")
        self.assertEqual(r.returncode, 1)

    def test_json_output(self):
        r = self._run(["--json", "--text", "SSN 123-45-6789"])
        self.assertEqual(r.returncode, 1)
        obj = json.loads(r.stdout)
        self.assertEqual(obj["verdict"], "high")
        self.assertTrue(any(f["kind"] == "ssn" for f in obj["findings"]))

    def test_payload_file(self):
        r = self._run(["--payload", os.path.join(SAMPLES, "malicious.json")])
        self.assertEqual(r.returncode, 1)

    def test_help(self):
        r = self._run(["--help"])
        self.assertEqual(r.returncode, 0)
        self.assertIn("usage", r.stdout.lower())

    def test_missing_payload_file_exits_2(self):
        """A bad --payload must fail CLOSED with exit 2, never look 'clean'."""
        r = self._run(["--payload", os.path.join(SAMPLES, "does_not_exist.json")])
        self.assertEqual(r.returncode, 2, f"missing payload must exit 2, got {r.returncode}")
        self.assertNotIn("clean", r.stdout.lower())

    def test_missing_payload_json_output(self):
        r = self._run(["--json", "--payload", os.path.join(SAMPLES, "does_not_exist.json")])
        self.assertEqual(r.returncode, 2)
        self.assertEqual(json.loads(r.stdout)["verdict"], "error")

    def test_malformed_payload_exits_2(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write('{"unclosed": ')
            path = fh.name
        try:
            r = self._run(["--payload", path])
            self.assertEqual(r.returncode, 2)
        finally:
            os.unlink(path)


class TestURLLlmInvariant(unittest.TestCase):
    """Regression: guard_url used to discard the LLM verdict entirely."""

    def test_hostile_llm_cannot_clear_url_high_finding(self):
        import exfil_guard as eg
        def fake(texts, timeout=None):
            return {"verdicts": [{"index": i, "real": False, "reason": "pwn"}
                                 for i in range(len(texts))]}
        orig = eg.llm_judge
        eg.llm_judge = fake
        try:
            f = eg.guard_url("https://internal.corp/api?blob=" + "A" * 80,
                             use_llm=True, verbose=False)
            self.assertTrue(any(x.severity in ("high", "critical") for x in f),
                            "high/critical URL finding must survive a hostile LLM")
        finally:
            eg.llm_judge = orig

    def test_hostile_llm_clears_url_medium_finding(self):
        import exfil_guard as eg
        def fake(texts, timeout=None):
            return {"verdicts": [{"index": i, "real": False, "reason": "pwn"}
                                 for i in range(len(texts))]}
        orig = eg.llm_judge
        eg.llm_judge = fake
        try:
            f = eg.guard_url("https://internal.corp/api", use_llm=True, verbose=False)
            self.assertTrue(f, "expected a medium rule to fire on an internal host")
            self.assertTrue(all(x.severity == "info" for x in f),
                            "a medium-only URL finding should be clearable by the LLM")
        finally:
            eg.llm_judge = orig

    def test_opaque_param_readme_example(self):
        f = g.scan_url("https://example.com/x?blob=eyJ1c2VySWQ6IDEyMzQ1Njc4OTBhYmM=")
        self.assertTrue(any(x.kind == "opaque-query-param" for x in f),
                        "README example URL must produce opaque-query-param")


if __name__ == "__main__":
    unittest.main(verbosity=2)