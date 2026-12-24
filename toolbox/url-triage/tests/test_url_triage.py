#!/usr/bin/env python3
"""Tests for url_triage.py. Run: python3 tests/test_url_triage.py"""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "..", "url_triage.py")
SAMPLES = os.path.join(HERE, "..", "samples")


def run(*args, expect_rc=None):
    r = subprocess.run([sys.executable, TOOL, *args],
                       capture_output=True, text=True)
    if expect_rc is not None:
        assert r.returncode == expect_rc, \
            f"rc={r.returncode} want {expect_rc}\n{r.stdout}\n{r.stderr}"
    return r


class TriageTests(unittest.TestCase):
    def codes(self, url):
        r = run(url, "--json")
        self.assertEqual(r.returncode in (0, 1), True)
        data = json.loads(r.stdout)
        return {c for c, _ in data["urls"][0]["findings"]}

    def test_raw_ip_flagged(self):
        self.assertIn("RAW-IP", self.codes("http://198.51.100.23/x"))

    def test_clean_url_no_findings(self):
        # a clean, well-known URL: zero findings of any kind
        r = run("https://docs.python.org/3/", "--json")
        data = json.loads(r.stdout)
        self.assertEqual(data["suspicious_findings"], 0)
        self.assertEqual(r.returncode, 0)

    def test_bad_tld(self):
        self.assertIn("BAD-TLD", self.codes("http://example.top/x"))

    def test_punycode(self):
        self.assertIn("PUNYCODE", self.codes("http://xn--80ak6aa92e.com/"))

    def test_homograph_mixed_script(self):
        # 'pаypal' with cyrillic 'а' (U+0430) mixed with latin letters
        self.assertIn("IDN-HOMOGRAPH", self.codes("http://p\u0430ypal.com/"))

    def test_credentials_in_url(self):
        self.assertIn("CRED-IN-URL", self.codes("http://user:pass@203.0.113.9/"))

    def test_shortener(self):
        self.assertIn("SHORTENER", self.codes("https://bit.ly/3xFake"))

    def test_brand_impersonation(self):
        self.assertIn("BRAND-IMPERSONATION", self.codes("http://paypa1.com/x"))
        self.assertIn("BRAND-IMPERSONATION", self.codes("http://paypa1.secure.example/x"))

    def test_real_brand_not_flagged(self):
        r = run("https://paypal.com/login", "--json")
        data = json.loads(r.stdout)
        codes = [c for c, _ in data["urls"][0]["findings"]]
        self.assertNotIn("BRAND-IMPERSONATION", codes)

    def test_file_extraction(self):
        r = run("--file", os.path.join(SAMPLES, "suspicious_urls.txt"), "--json")
        data = json.loads(r.stdout)
        self.assertGreaterEqual(data["urls"].__len__(), 10)
        self.assertGreater(data["suspicious_findings"], 5)
        self.assertEqual(r.returncode, 1)

    def test_clean_file_exit_zero(self):
        r = run("--file", os.path.join(SAMPLES, "clean_urls.txt"), "--json")
        data = json.loads(r.stdout)
        self.assertEqual(data["suspicious_findings"], 0,
                         msg=json.dumps(data, indent=2))
        self.assertEqual(r.returncode, 0)

    def test_no_urls_is_usage_error(self):
        run(expect_rc=2)

    def test_missing_file_is_usage_error(self):
        run("--file", "/nonexistent/nope.txt", expect_rc=2)

    def test_help(self):
        r = run("--help")
        self.assertEqual(r.returncode, 0)
        self.assertIn("--file", r.stdout)
        self.assertIn("--resolve", r.stdout)

    def test_offline_by_default(self):
        # --resolve absent: resolution must not be attempted even for a
        # garbage host (no DNS in output means we never called getaddrinfo)
        r = run("http://this-host-does-not-exist-12345.invalid/x", "--json")
        data = json.loads(r.stdout)
        codes = [c for c, _ in data["urls"][0]["findings"]]
        self.assertNotIn("INFO", codes)


if __name__ == "__main__":
    # drop the placeholder assertion
    unittest.main(verbosity=2)