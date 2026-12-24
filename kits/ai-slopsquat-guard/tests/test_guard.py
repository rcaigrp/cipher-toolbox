#!/usr/bin/env python3
"""Tests for slopsquat-guard. Run on your own machine: python3 tests/test_guard.py
No live network required: registry checks are exercised against stubs.
Fake package names below are fictional test fixtures; nothing is installed."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import guard  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "..", "samples")


class ExtractionTests(unittest.TestCase):
    def test_extracts_pip_install_names(self):
        pkgs, urls = guard.extract_from_text("pip install requests flask==3.0")
        names = {n for n, _, _ in pkgs}
        self.assertIn("requests", names)
        self.assertIn("flask", names)
        self.assertEqual(urls, [])

    def test_extracts_npm_and_urls(self):
        pkgs, urls = guard.extract_from_text(
            "npm install lodash\nsee https://example.com/docs")
        names = {n for n, _, _ in pkgs}
        self.assertIn("lodash", names)
        self.assertTrue(any(u[0].startswith("https://example.com") for u in urls))

    def test_requirements_lines(self):
        with open(os.path.join(SAMPLES, "benign_requirements.txt")) as fh:
            text = fh.read()
        pkgs, _ = guard.extract_from_text(text)
        names = {n for n, _, _ in pkgs}
        self.assertEqual(names, {"requests", "flask", "numpy", "pyyaml"})


class RuleTests(unittest.TestCase):
    def test_fused_name_flagged(self):
        f = guard.rule_findings("react-codeshift", "pypi", "")
        self.assertTrue(f)
        self.assertIn("fused-name", f[0])

    def test_generic_suffix_flagged(self):
        f = guard.rule_findings("dataframe-utils", "pypi", "")
        self.assertTrue(f)

    def test_real_name_not_flagged(self):
        self.assertEqual(guard.rule_findings("requests", "pypi", ""), [])

    def test_url_raw_ip_flagged(self):
        f = guard.url_findings("http://198.51.100.23:8080/status")
        self.assertTrue(any("raw IP" in x for x in f))

    def test_url_bad_tld_flagged(self):
        f = guard.url_findings("http://fastapi-jwtauthx-docs.xyz/login")
        self.assertTrue(any(".xyz" in x for x in f))

    def test_clean_url_not_flagged(self):
        self.assertEqual(guard.url_findings("https://expressjs.com/en/4x/api.html"), [])


class RegistryStubTests(unittest.TestCase):
    """The registry check is optional and read-only; verified with stubs only."""

    def test_registry_exists_handles_404_as_false(self):
        import urllib.error

        class FakeResp:
            status = 200
            def __enter__(self): return self
            def __exit__(self, *a): return False

        calls = {}

        def fake_urlopen(req, timeout=None):
            calls["url"] = req.full_url
            return FakeResp()

        orig = guard.urllib.request.urlopen
        guard.urllib.request.urlopen = fake_urlopen
        try:
            self.assertTrue(guard.registry_exists("requests", "pypi"))
            self.assertIn("pypi.org/pypi/requests/json", calls["url"])

            def fake_404(req, timeout=None):
                raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
            guard.urllib.request.urlopen = fake_404
            self.assertFalse(guard.registry_exists("definitely-not-a-real-pkg-zzz", "pypi"))
        finally:
            guard.urllib.request.urlopen = orig


class EndToEndTests(unittest.TestCase):
    def run_guard(self, sample, extra=()):
        import subprocess
        cmd = [sys.executable, os.path.join(HERE, "..", "guard.py"),
               os.path.join(SAMPLES, sample), "--no-llm", *extra]
        return subprocess.run(cmd, capture_output=True, text=True)

    def test_benign_sample_clean(self):
        r = self.run_guard("benign_requirements.txt")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("no findings", r.stdout)

    def test_benign_readme_clean(self):
        r = self.run_guard("benign_readme.md")
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_malicious_sample_flags(self):
        r = self.run_guard("agent_transcript_slopsquat.txt")
        self.assertEqual(r.returncode, 1, r.stdout)
        for expected in ("react-codeshift", "raw IP", "198.51.100.23",
                         "doesn't exist"):
            self.assertIn(expected, r.stdout)

    def test_json_output(self):
        import json
        r = self.run_guard("agent_transcript_slopsquat.txt", ["--json"])
        data = json.loads(r.stdout)
        self.assertGreaterEqual(len(data["findings"]), 4)
        self.assertTrue(any(f["severity"] == "HIGH" for f in data["findings"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)