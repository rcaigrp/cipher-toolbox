#!/usr/bin/env python3
"""test_mitigate.py — prove mitigate.py is safe by default and only acts when told to."""

import io
import os
import subprocess
import sys
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import mitigate  # noqa: E402

MITIGATE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "mitigate.py")


class TestDryRun(unittest.TestCase):
    def test_dry_run_never_calls_auditctl(self):
        """Default run must not shell out to auditctl even once."""
        with mock.patch.object(os, "system") as sysmock, \
                mock.patch.object(os, "popen", return_value=""):
            out = io.StringIO()
            with redirect_stdout(out):
                rc = mitigate.propose(apply_audit=False)
        self.assertEqual(rc, 0)
        sysmock.assert_not_called()
        self.assertIn("DRY RUN", out.getvalue())

    def test_dry_run_lists_every_manual_action(self):
        out = io.StringIO()
        with redirect_stdout(out):
            mitigate.propose(apply_audit=False)
        text = out.getvalue()
        for action in mitigate.MANUAL_ACTIONS:
            self.assertIn(action.split(":")[0], text)

    def test_dry_run_shows_audit_rules_without_installing(self):
        out = io.StringIO()
        with redirect_stdout(out):
            mitigate.propose(apply_audit=False)
        for rule in mitigate.AUDIT_RULES:
            if rule.startswith("#"):
                continue
            self.assertIn(rule, out.getvalue())

    def test_main_without_flags_is_readonly(self):
        with mock.patch.object(os, "system") as sysmock:
            rc = mitigate.main([])
        self.assertEqual(rc, 0)
        sysmock.assert_not_called()

    def test_cli_exit_code_zero_on_dry_run(self):
        res = subprocess.run([sys.executable, MITIGATE],
                             capture_output=True, text=True, timeout=60)
        self.assertEqual(res.returncode, 0)
        self.assertIn("DRY RUN", res.stdout)
        self.assertNotIn("Applied", res.stdout)


class TestApplyPath(unittest.TestCase):
    def test_apply_without_auditctl_is_usage_error(self):
        """--apply-audit with no auditctl must fail loudly, not silently succeed."""
        with mock.patch.object(mitigate, "have", return_value=False), \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            rc = mitigate.propose(apply_audit=True)
        self.assertEqual(rc, 2)

    def test_apply_with_auditctl_invokes_auditctl_per_rule(self):
        calls = []

        def fake_system(cmd):
            calls.append(cmd)
            return 0

        with mock.patch.object(mitigate, "have", return_value=True), \
                mock.patch.object(os, "system", side_effect=fake_system):
            rc = mitigate.propose(apply_audit=True)
        self.assertEqual(rc, 0)
        installed = [c for c in calls if c.startswith("auditctl ")]
        # one call per non-comment rule
        expected = sum(1 for r in mitigate.AUDIT_RULES if not r.startswith("#"))
        self.assertEqual(len(installed), expected)
        for c in installed:
            self.assertIn("auditctl ", c)
            self.assertTrue(any(k in c for k in ("sandbox_broker_path", "sandbox_devnode")))


class TestSafetyProperties(unittest.TestCase):
    def test_never_references_dangerous_operations(self):
        """Grep the source for forbidden verbs: it must not run/stop/delete containers."""
        src = open(MITIGATE).read().lower()
        for bad in ("podman run", "docker run", "docker stop", "podman stop",
                    "systemctl stop", "rm -rf", "requests.", "urllib", "socket."):
            self.assertNotIn(bad, src)


if __name__ == "__main__":
    unittest.main(verbosity=2)
