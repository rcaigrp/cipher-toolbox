#!/usr/bin/env python3
"""Tests for ai-patch-window-guard guard.py. Run: python3 test_guard.py"""

import json
import os
import subprocess
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")
ADVISORY = os.path.join(SAMPLES, "advisory-papercut.yaml")


def run(args, expect_exit=None):
    p = subprocess.run(
        [sys.executable, os.path.join(HERE, "guard.py")] + args,
        capture_output=True, text=True)
    if expect_exit is not None:
        assert p.returncode == expect_exit, \
            f"exit {p.returncode} != {expect_exit}\n{p.stdout}\n{p.stderr}"
    return p


class TestParser(unittest.TestCase):
    def test_advisory(self):
        adv = guard.parse_advisory(open(ADVISORY).read())
        self.assertEqual(adv["product"], "PaperCut NG/MF")
        self.assertTrue(adv["exploited"])
        self.assertEqual(adv["fixed_in"], "26.0.8, 25.0.15")
        self.assertEqual(len(adv["cves"]), 1)
        self.assertEqual(adv["cves"][0]["id"], "CVE-2026-142748")

    def test_sbom_plain(self):
        pkgs = guard.parse_sbom(open(os.path.join(SAMPLES, "sbom-exposed.txt")).read())
        names = {p["name"] for p in pkgs}
        self.assertIn("papercut-ng-mf", names)

    def test_sbom_cyclonedx(self):
        pkgs = guard.parse_sbom(open(os.path.join(SAMPLES, "sbom-cyclonedx.json")).read())
        names = {p["name"] for p in pkgs}
        self.assertIn("papercut-mf", names)
        self.assertIn("log4j-core", names)


class TestMatching(unittest.TestCase):
    def setUp(self):
        self.adv = guard.parse_advisory(open(ADVISORY).read())

    def test_exposed_host_matches_below_fixed(self):
        pkgs = guard.parse_sbom(open(os.path.join(SAMPLES, "sbom-exposed.txt")).read())
        matches, _ = guard.match_advisory(self.adv, pkgs)
        self.assertEqual(len(matches), 1)
        m = matches[0]
        self.assertEqual(m["version_status"], "below-fixed")
        self.assertIn("CVE-2026-142748", m["cves"])

    def test_patched_host_at_or_above(self):
        pkgs = guard.parse_sbom(open(os.path.join(SAMPLES, "sbom-patched.txt")).read())
        matches, _ = guard.match_advisory(self.adv, pkgs)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["version_status"], "at-or-above-fixed")

    def test_benign_host_no_match(self):
        pkgs = guard.parse_sbom(open(os.path.join(SAMPLES, "sbom-benign.txt")).read())
        matches, _ = guard.match_advisory(self.adv, pkgs)
        self.assertEqual(matches, [])

    def test_cyclonedx_match(self):
        pkgs = guard.parse_sbom(open(os.path.join(SAMPLES, "sbom-cyclonedx.json")).read())
        matches, _ = guard.match_advisory(self.adv, pkgs)
        self.assertEqual(len(matches), 1)  # papercut-mf matched, log4j not


class TestScore(unittest.TestCase):
    def test_scoring_bounded(self):
        adv = guard.parse_advisory(open(ADVISORY).read())
        pkgs = guard.parse_sbom(open(os.path.join(SAMPLES, "sbom-exposed.txt")).read())
        matches, _ = guard.match_advisory(adv, pkgs)
        s = guard.score(matches[0], adv, "internet-facing server, holds PHI")
        self.assertTrue(0 <= s <= 100)
        self.assertGreaterEqual(s, 75)  # exploited + below-fixed + exposure


class TestCLI(unittest.TestCase):
    def test_exposed_exits_1(self):
        p = run([ADVISORY, os.path.join(SAMPLES, "sbom-exposed.txt"),
                 "--rules-only",
                 "--exposure-notes", "internet-facing"],
                expect_exit=1)
        self.assertIn("papercut-ng-mf", p.stdout)
        self.assertIn("/100", p.stdout)

    def test_benign_exits_0(self):
        p = run([ADVISORY, os.path.join(SAMPLES, "sbom-benign.txt"), "--rules-only"],
                expect_exit=0)
        self.assertIn("No installed packages matched", p.stdout)

    def test_json_output(self):
        p = run([ADVISORY, os.path.join(SAMPLES, "sbom-exposed.txt"),
                 "--rules-only", "--json"], expect_exit=1)
        data = json.loads(p.stdout)
        self.assertEqual(data["product"], "PaperCut NG/MF")
        self.assertEqual(len(data["results"]), 1)

    def test_llm_unreachable_still_works(self):
        env = dict(os.environ, LLM_URL="http://127.0.0.1:9/v1")
        p = subprocess.run(
            [sys.executable, os.path.join(HERE, "guard.py"), ADVISORY,
             os.path.join(SAMPLES, "sbom-exposed.txt")],
            capture_output=True, text=True, env=env)
        self.assertEqual(p.returncode, 1)
        self.assertIn("rules-only", p.stdout)
        self.assertNotIn("Traceback", p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)