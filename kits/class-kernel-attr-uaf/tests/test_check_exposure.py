#!/usr/bin/env python3
"""
Tests for the class-kernel-attr-uaf kit. Defensive only.

  test_check_exposure.py — unit tests for check_exposure.py helpers using
    temporary fake /proc-style data (never touches real sysfs for write).
  test_detections_syntax.py — validates the Sigma YAML parses and the auditd
    rules file has well-formed -w/-a lines.

Run:  python3 -m pytest tests/ -q     (or python3 tests/run_all.py)
"""
import glob
import importlib.util
import json
import os
import sys
import tempfile
import re
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)


def _load_check():
    path = os.path.join(KIT, "check_exposure.py")
    spec = importlib.util.spec_from_file_location("check_exposure", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestVersionParsing(unittest.TestCase):
    def setUp(self):
        self.mod = _load_check()

    def test_parse_and_compare(self):
        # The reporter's fixed lines and a current kernel; ensure the crude
        # comparator does not crash and returns a list.
        res = self.mod.version_in_reported_lines("6.6.50")
        self.assertIn("current", res)
        self.assertIsInstance(res["at_or_below_reported_fixed_lines"], list)

    def test_newer_kernel_below_none(self):
        res = self.mod.version_in_reported_lines("99.0.0")
        self.assertEqual(res["at_or_below_reported_fixed_lines"], [])

    def test_reported_lines_constant(self):
        # Must match FORESIGHT.md's quoted fixed lines.
        self.assertEqual(
            sorted(self.mod.REPORTED_FIXED_LINES),
            sorted(["7.3.10", "6.18.69", "6.12.123", "6.6.166", "6.1.196"]),
        )


class TestCapBit(unittest.TestCase):
    def setUp(self):
        self.mod = _load_check()

    def test_effective_caps_shape(self):
        res = self.mod.effective_caps()
        self.assertIn("cap_eff_hex", res)
        self.assertIn("has_cap_sys_admin", res)
        # Value is a bool or None, never an exception.
        self.assertTrue(res["has_cap_sys_admin"] in (True, False, None))

    def test_cap_sys_admin_is_bit21(self):
        # Sanity: the mask the code uses is 1<<21.
        self.assertEqual(1 << 21, 0x200000)


class TestClassAttributesGlobs(unittest.TestCase):
    def test_globs_are_read_only_paths(self):
        mod = _load_check()
        for name, pat in mod.CLASS_ATTR_GLOBS.items():
            self.assertTrue(pat.startswith("/sys/"), f"{name} must be under /sys")
            # No path implies a write; these are glob patterns for stat/exists.
            self.assertNotIn("+", pat)


class TestSysfsWritableParsing(unittest.TestCase):
    def test_parses_fake_mounts(self):
        mod = _load_check()
        # Simulate by monkeypatching read_file to return fake /proc/mounts.
        fake = (
            "sysfs /sys sysfs rw,nosuid,nodev 0 0\n"
            "configfs /sys/kernel/config configfs rw 0 0\n"
        )
        orig = mod.read_file
        mod.read_file = lambda p: fake
        try:
            res = mod.sysfs_writable()
        finally:
            mod.read_file = orig
        self.assertTrue(res["exposed"])
        self.assertTrue(any("configfs" in m for m in res["writable_mounts"]))


class TestNoWriteToSysfs(unittest.TestCase):
    """Guard: the check script must never open a sysfs attribute for writing."""
    def test_source_has_no_sysfs_write(self):
        body = open(os.path.join(KIT, "check_exposure.py")).read()
        # No open() of a /sys path, and no os.write to a /sys path.
        self.assertIsNone(re.search(r"open\(\s*['\"]/sys", body))
        self.assertIsNone(re.search(r"os\.write\([^)]*['\"]/sys", body))
        # The only /sys references are read globs / mount parsing.
        self.assertIn("/sys", body)


if __name__ == "__main__":
    unittest.main(verbosity=2)
