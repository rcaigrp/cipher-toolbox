#!/usr/bin/env python3
"""Regression tests for the fixes made during review.

Each test names the bug it locks down. Run with the main suite:
    python3 tests/test_url_triage.py
"""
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


def codes_of(url):
    r = run(url, "--json", expect_rc=None)
    data = json.loads(r.stdout)
    return {c for c, _ in data["urls"][0]["findings"]}


class RegressionTests(unittest.TestCase):
    """Bugs found and fixed in review, one test each."""

    def test_fragment_host_from_query_at(self):
        # BUG: FRAGMENT-HOST only looked for '@' inside the path, so an '@'
        # in the query/fragment (the ambiguous case) was never reported.
        self.assertIn("FRAGMENT-HOST",
                      codes_of("http://user:pass@198.51.100.23/p?a@b"))

    def test_single_at_is_not_fragment_host(self):
        # One '@' in the authority is normal userinfo, not parser confusion.
        self.assertNotIn("FRAGMENT-HOST",
                         codes_of("https://paypal.com.evil.tk/x"))
        self.assertNotIn("FRAGMENT-HOST",
                         codes_of("http://user:pass@198.51.100.23/x"))

    def test_at_in_query_without_userinfo_is_not_cred(self):
        # BUG: the credential test scanned everything after '://', so an '@'
        # deep in a redirect query was reported as embedded credentials.
        codes = codes_of("https://example.test/s?redirect=http://b.test@")
        self.assertNotIn("CRED-IN-URL", codes)

    def test_credentials_still_detected(self):
        self.assertIn("CRED-IN-URL",
                      codes_of("http://user:pass@203.0.113.9/axis2/admin"))
        self.assertIn("CRED-IN-URL",
                      codes_of("http://user@203.0.113.9/axis2/admin"))

    def test_brand_label_earlier_in_host_detected(self):
        # BUG: the brand-label scan only looked at labels[:-2], so a brand
        # label in the second-to-last position was missed.
        self.assertIn("BRAND-IMPERSONATION",
                      codes_of("https://app--docusign.com.signin-alert.click/auth"))

    def test_www_prefix_strip_is_literal(self):
        # BUG: lstrip("www.") strips any of the characters w/. , so
        # "we.work" became "e.work" and a brand "wework.com" was mangled.
        # exercise load_brands directly
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                         encoding="utf-8") as fh:
            fh.write("wework.com\n")
            path = fh.name
        try:
            import importlib.util
            spec = importlib.util.spec_from_file_location("ut", TOOL)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            domains = {b for b, _custom in mod.load_brands(path)}
            self.assertIn("wework.com", domains,
                          "www. strip must not eat the leading 'w'")
            self.assertNotIn("ework.com", domains)
        finally:
            os.unlink(path)

    def test_custom_brands_www_prefix(self):
        # A brand written as www.evilcorp.com must match evilcorp.com.
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False,
                                         encoding="utf-8") as fh:
            fh.write("www.evilcorp.com\n")
            path = fh.name
        try:
            r = run("--brands", path, "http://evilcorp.com/x", "--json")
            data = json.loads(r.stdout)
            self.assertIn("BRAND-IMPERSONATION",
                          {c for c, _ in data["urls"][0]["findings"]})
        finally:
            os.unlink(path)

    def test_bad_tld_not_doubled_on_brand_lookalike(self):
        # paypal.work is a brand impersonation, not a ".work is bad TLD" case.
        codes = codes_of("http://paypal.work/x")
        self.assertIn("BRAND-IMPERSONATION", codes)

    def test_clean_sample_still_clean(self):
        # The fixes must not introduce findings on the clean fixture.
        r = run("--file", os.path.join(SAMPLES, "clean_urls.txt"), "--json")
        data = json.loads(r.stdout)
        self.assertEqual(data["suspicious_findings"], 0,
                         msg=json.dumps(data, indent=2))

    def test_brand_lookalike_short_tld_not_double_blamed(self):
        # BUG: BAD-TLD suppressed a host that BRAND-IMPERSONATION should
        # have reported: lev() returns 99 when the two strings differ in
        # length by more than two, so paypal.work (3 from paypal.com) was
        # neither a lookalike nor flagged for .work.
        codes = codes_of("http://paypal.work/login")
        self.assertIn("BRAND-IMPERSONATION", codes)
        self.assertNotIn("BAD-TLD", codes)

    def test_bad_tld_still_flagged_without_brand_signal(self):
        # The suppression must not swallow ordinary abuse TLDs.
        self.assertIn("BAD-TLD", codes_of("http://paypa1-secure.top/signin"))

    def test_suspicious_sample_counts(self):
        r = run("--file", os.path.join(SAMPLES, "suspicious_urls.txt"), "--json")
        data = json.loads(r.stdout)
        self.assertGreaterEqual(data["suspicious_findings"], 11)
        self.assertEqual(r.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)