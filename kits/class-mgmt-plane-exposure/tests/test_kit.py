#!/usr/bin/env python3
"""Tests for the mgmt-plane exposure kit. Run: python3 tests/test_kit.py"""
import os
import re
import socket
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
sys.path.insert(0, KIT)
import check_exposure as ce  # noqa: E402


class TestCheckExposure(unittest.TestCase):
    def test_script_runs_clean_on_self(self):
        p = subprocess.run([sys.executable, os.path.join(KIT, "check_exposure.py")],
                           capture_output=True, text=True)
        self.assertIn(p.returncode, (0, 1))  # 1 is a valid "findings" result
        self.assertIn("Management-plane exposure check", p.stdout)

    def test_listeners_parses_real_sockets(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        try:
            socks = ce.listeners()
            self.assertTrue(any(p == port and not w for p, _, w in socks),
                            f"own test listener on 127.0.0.1:{port} not seen")
        finally:
            s.close()

    def test_wildcard_detection(self):
        s = socket.socket()
        s.bind(("0.0.0.0", 0))
        s.listen(1)
        port = s.getsockname()[1]
        try:
            socks = ce.listeners()
            self.assertTrue(any(p == port and w for p, _, w in socks))
        finally:
            s.close()

    def test_mgmt_port_table(self):
        self.assertIn(8443, ce.MGMT_PORTS)
        self.assertTrue(ce.MGMT_PROC.search("vpxd"))
        self.assertFalse(ce.MGMT_PROC.search("sshd"))

    def test_readable_secret_files_no_crash(self):
        # just must not raise, on any host
        ce.readable_secret_files()


class TestMitigateDryRun(unittest.TestCase):
    def test_dry_run_default(self):
        p = subprocess.run([sys.executable, os.path.join(KIT, "mitigate_dryrun.py")],
                           capture_output=True, text=True)
        self.assertIn(p.returncode, (0, 1))
        self.assertNotIn("(DONE)", p.stdout)  # never actually applies by default

    def test_apply_requires_ack(self):
        p = subprocess.run([sys.executable, os.path.join(KIT, "mitigate_dryrun.py"), "--apply"],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)
        self.assertIn("Refusing", p.stdout)


class TestDetections(unittest.TestCase):
    def test_sigma_rules_have_required_fields(self):
        import yaml
        for name in ("webserver_spawns_shell.yml", "mgmt_plane_persistence_writes.yml"):
            with open(os.path.join(KIT, "detections", name)) as fh:
                d = yaml.safe_load(fh)
            for k in ("title", "logsource", "detection", "level"):
                self.assertIn(k, d, f"{name} missing {k}")

    def test_suricata_rule_syntax(self):
        rules = open(os.path.join(KIT, "detections", "mgmt_plane_exposure.rules")).read()
        n = 0
        for line in rules.strip().splitlines():
            if line.startswith(("alert", "var")):
                n += 1
                if line.startswith("alert"):
                    self.assertRegex(line, r"sid:\d+;")
        self.assertGreaterEqual(n, 4)  # var + 3 alert rules

    def test_yara_compiles(self):
        try:
            import yara
        except ImportError:
            self.skipTest("yara-python not installed; syntax-checked only")
        yara.compile(os.path.join(KIT, "detections", "mgmt_plane_config_secrets.yar"))


if __name__ == "__main__":
    unittest.main(verbosity=2)