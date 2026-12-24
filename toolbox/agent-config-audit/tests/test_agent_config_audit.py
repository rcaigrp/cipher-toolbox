#!/usr/bin/env python3
"""Unit tests for agent_config_audit.py. Run: python3 tests/test_agent_config_audit.py"""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import agent_config_audit as A

FIX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")


def audit_text(name):
    path = os.path.join(FIX, name)
    with open(path, "rb") as f:
        raw = f.read()
    findings = []
    A.audit_file(path, findings)
    return findings


def rules(findings):
    return {fd.rule for fd in findings}


class TestDirtyMcp(unittest.TestCase):
    def setUp(self):
        self.f = audit_text("dirty_mcp.json")
        self.r = rules(self.f)

    def test_a1_plaintext(self):
        self.assertIn("A1_PLAINTEXT_REMOTE", self.r)

    def test_a2_url_creds(self):
        self.assertIn("A2_URL_CREDENTIALS", self.r)

    def test_a2_env_creds(self):
        self.assertIn("A2_ENV_CREDENTIAL", self.r)

    def test_a3_shell_wrapper(self):
        self.assertIn("A3_SHELL_WRAPPER", self.r)

    def test_a6_dangerous_env(self):
        self.assertIn("A6_DANGEROUS_ENV", self.r)

    def test_a5_unpinned_runner(self):
        self.assertIn("A5_UNPINNED_RUNNER", self.r)

    def test_a7_injection(self):
        self.assertIn("A7_INJECTION_STRING", self.r)

    def test_a8_wildcard(self):
        self.assertIn("A8_WILDCARD_PERMISSION", self.r)

    def test_a9_broad_filesystem(self):
        self.assertIn("A9_BROAD_FILESYSTEM", self.r)

    def test_pinned_uvx_not_flagged(self):
        # pinned-uvx server must NOT produce A5
        a5 = [fd for fd in self.f if fd.rule == "A5_UNPINNED_RUNNER"]
        for fd in a5:
            self.assertNotIn("pinned-uvx", fd.loc)

    def test_severity_order(self):
        # critical findings must come first when sorted
        ordered = sorted(self.f, key=lambda d: -A.sev(d.sev))
        self.assertEqual(ordered[0].sev, "critical")


class TestCleanMcp(unittest.TestCase):
    def test_clean(self):
        f = audit_text("clean_mcp.json")
        # only the env-var-placeholder style must not trip; expect zero findings
        self.assertEqual(f, [], f"unexpected findings: {[fd.line() for fd in f]}")


class TestToml(unittest.TestCase):
    def test_toml_dirty(self):
        if not A.HAVE_TOML:
            self.skipTest("tomllib unavailable")
        f = audit_text("dirty_config.toml")
        self.assertIn("A5_UNPINNED_RUNNER", rules(f))
        self.assertIn("A1_PLAINTEXT_REMOTE", rules(f))


class TestDupKeys(unittest.TestCase):
    def test_dup_keys_flagged(self):
        f = audit_text("dup_keys.json")
        self.assertIn("A10_DUPLICATE_KEY", rules(f))


class TestBroken(unittest.TestCase):
    def test_broken_json_fails_closed(self):
        f = audit_text("broken.json")
        self.assertIn("CFG_PARSE", rules(f))


class TestJsonc(unittest.TestCase):
    def test_jsonc_parses(self):
        f = audit_text("jsonc_config.json")
        # no parse failure, no findings expected for this benign config
        self.assertNotIn("CFG_PARSE", rules(f))
        self.assertEqual(f, [], f"unexpected findings: {[fd.line() for fd in f]}")


class TestWorldWritableCwd(unittest.TestCase):
    def test_a4_world_writable(self):
        with tempfile.TemporaryDirectory() as td:
            os.chmod(td, 0o777)
            path = os.path.join(td, "cfg.json")
            with open(path, "w") as fh:
                json.dump({"mcpServers": {"s": {"command": "node", "args": ["x.js"], "cwd": td}}}, fh)
            findings = []
            A.audit_file(path, findings)
            self.assertIn("A4_WORLD_WRITABLE_CWD", rules(findings))


class TestMasking(unittest.TestCase):
    def test_secret_masked_in_evidence(self):
        m = A._mask("sk-abcdefghijklmnop1234")
        self.assertIn("…", m)
        self.assertLess(len(m), 30)

    def test_mask_secret_redacts(self):
        s = A.mask_secret("key=AKIAABCDEFGH12345678 end")
        self.assertNotIn("AKIAABCDEFGH12345678", s)


class TestExitCodes(unittest.TestCase):
    def test_main_exit_codes(self):
        rc_clean = A.main([os.path.join(FIX, "clean_mcp.json")])
        self.assertEqual(rc_clean, 0)
        rc_dirty = A.main([os.path.join(FIX, "dirty_mcp.json")])
        self.assertEqual(rc_dirty, 1)
        rc_broken = A.main([os.path.join(FIX, "broken.json")])
        self.assertEqual(rc_broken, 2)

    def test_findings_beat_parse_failure(self):
        """--min-severity critical with a broken file AND a critical finding
        in the same directory must exit 1, not 2: real findings dominate;
        parse failure only forces exit 2 when nothing at threshold exists."""
        import contextlib, io, tempfile, shutil
        d = tempfile.mkdtemp()
        try:
            shutil.copy(os.path.join(FIX, "broken.json"), d)
            shutil.copy(os.path.join(FIX, "dirty_mcp.json"), d)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = A.main([d, "--min-severity", "critical"])
            self.assertEqual(rc, 1, "critical findings must dominate the parse failure")

            # broken file alone at critical threshold -> still 2 (fail closed)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc = A.main([os.path.join(FIX, "broken.json"),
                             "--min-severity", "critical"])
            self.assertEqual(rc, 2)
        finally:
            shutil.rmtree(d)

    def test_min_severity_threshold(self):
        """A medium-only finding must exit 0 under --min-severity high."""
        out = __import__("io").StringIO()
        import contextlib
        with contextlib.redirect_stdout(out):
            rc = A.main([os.path.join(FIX, "mixed_severity.json"),
                         "--min-severity", "high"])
        self.assertEqual(rc, 0)
        with contextlib.redirect_stdout(out):
            rc = A.main([os.path.join(FIX, "mixed_severity.json"),
                         "--min-severity", "low"])
        self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)