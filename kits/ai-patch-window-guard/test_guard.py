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


def read(path):
    """Read a sample file and close it."""
    with open(path, encoding="utf-8") as f:
        return f.read()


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
        adv = guard.parse_advisory(read(ADVISORY))
        self.assertEqual(adv["product"], "PaperCut NG/MF")
        self.assertTrue(adv["exploited"])
        self.assertEqual(adv["fixed_in"], "26.0.8, 25.0.15")
        self.assertEqual(len(adv["cves"]), 1)
        self.assertEqual(adv["cves"][0]["id"], "CVE-2026-142748")

    def test_sbom_plain(self):
        pkgs = guard.parse_sbom(read(os.path.join(SAMPLES, "sbom-exposed.txt")))
        names = {p["name"] for p in pkgs}
        self.assertIn("papercut-ng-mf", names)

    def test_sbom_cyclonedx(self):
        pkgs = guard.parse_sbom(read(os.path.join(SAMPLES, "sbom-cyclonedx.json")))
        names = {p["name"] for p in pkgs}
        self.assertIn("papercut-mf", names)
        self.assertIn("log4j-core", names)


class TestMatching(unittest.TestCase):
    def setUp(self):
        self.adv = guard.parse_advisory(read(ADVISORY))

    def test_exposed_host_matches_below_fixed(self):
        pkgs = guard.parse_sbom(read(os.path.join(SAMPLES, "sbom-exposed.txt")))
        matches, _ = guard.match_advisory(self.adv, pkgs)
        self.assertEqual(len(matches), 1)
        m = matches[0]
        self.assertEqual(m["version_status"], "below-fixed")
        self.assertIn("CVE-2026-142748", m["cves"])

    def test_patched_host_at_or_above(self):
        pkgs = guard.parse_sbom(read(os.path.join(SAMPLES, "sbom-patched.txt")))
        matches, _ = guard.match_advisory(self.adv, pkgs)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["version_status"], "at-or-above-fixed")

    def test_benign_host_no_match(self):
        pkgs = guard.parse_sbom(read(os.path.join(SAMPLES, "sbom-benign.txt")))
        matches, _ = guard.match_advisory(self.adv, pkgs)
        self.assertEqual(matches, [])

    def test_cyclonedx_match(self):
        pkgs = guard.parse_sbom(read(os.path.join(SAMPLES, "sbom-cyclonedx.json")))
        matches, _ = guard.match_advisory(self.adv, pkgs)
        self.assertEqual(len(matches), 1)  # papercut-mf matched, log4j not


class TestScore(unittest.TestCase):
    def test_scoring_bounded(self):
        adv = guard.parse_advisory(read(ADVISORY))
        pkgs = guard.parse_sbom(read(os.path.join(SAMPLES, "sbom-exposed.txt")))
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

class TestRegression(unittest.TestCase):
    """Cover the defects found in review (spdx version, CVE attribution,
    multi-release-line fixes, unpatched-CVE priority, bad input, empty SBOM)."""

    def test_spdx_versioninfo_is_parsed(self):
        # SPDX 2.x keys the version "versionInfo"; it must not parse as empty.
        doc = ('{"SPDXVersion": "SPDX-2.3", "packages": ['
               '{"name": "papercut-ng-mf", "versionInfo": "25.0.10"}]}')
        pkgs = guard.parse_sbom(doc)
        self.assertEqual(pkgs[0]["version"], "25.0.10")

    def test_token_overlap_does_not_inherit_cves(self):
        # A package matched only by product-name token overlap must not be told
        # it carries the advisory's CVEs.
        adv = guard.parse_advisory(
            "product: PaperCut NG/MF\n"
            "fixed_in: \"26.0.8\"\n"
            "cves:\n  - id: CVE-2026-142748\n    pkg: papercut-ng-mf\n")
        matches, _ = guard.match_advisory(adv, guard.parse_sbom("papercut-addon=1.0\n"))
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["cves"], [])
        self.assertEqual(matches[0]["match_basis"], "token-overlap")

    def test_declared_pkg_still_gets_its_cve(self):
        adv = guard.parse_advisory(read(ADVISORY))
        matches, _ = guard.match_advisory(adv, guard.parse_sbom("papercut-ng-mf=25.0.10\n"))
        self.assertEqual(matches[0]["cves"], ["CVE-2026-142748"])
        self.assertEqual(matches[0]["match_basis"], "cve-pkg")

    def test_multi_release_line_version_status(self):
        # Documented (and correct) behaviour: with several fixed lines the host is
        # compared to the earliest one, so it is only below-fixed if it is under
        # every line the vendor fixed. Pin it so a later "fix" can't silently flip it.
        adv = guard.parse_advisory(read(ADVISORY))
        for ver, expected in [("25.0.14", "below-fixed"),
                              ("25.0.15", "at-or-above-fixed"),
                              ("26.0.7", "at-or-above-fixed"),
                              ("26.0.8", "at-or-above-fixed")]:
            matches, _ = guard.match_advisory(adv, guard.parse_sbom(f"papercut-ng-mf={ver}\n"))
            self.assertEqual(matches[0]["version_status"], expected, ver)

    def test_unpatched_cve_scores_at_least_as_high_as_patched(self):
        # What you cannot fix yet is the whole point of the score.
        adv_un = guard.parse_advisory(
            "product: X\nexploited: false\ncves:\n"
            "  - id: CVE-2026-111111\n    status: unpatched\n    pkg: x\n")
        adv_pa = guard.parse_advisory(
            "product: X\nexploited: false\ncves:\n"
            "  - id: CVE-2026-111111\n    status: patched\n    pkg: x\n")
        pkg = [{"name": "x", "version": "1.0", "version_status": "unknown"}]
        self.assertGreater(guard.score(pkg[0], adv_un, ""),
                           guard.score(pkg[0], adv_pa, ""))

    def test_missing_file_is_clean_error_not_traceback(self):
        p = run([ADVISORY, os.path.join(SAMPLES, "does-not-exist.txt"),
                 "--rules-only"], expect_exit=2)
        self.assertIn("cannot read input", p.stderr)
        self.assertNotIn("Traceback", p.stderr)

    def test_empty_sbom_says_it_says_nothing(self):
        # An unreadable/empty inventory must not read as a clean bill of health.
        blank = os.path.join(HERE, "_blank_sbom_test.txt")
        with open(blank, "w") as f:
            f.write("# nothing but a comment\n\n")
        try:
            p = run([ADVISORY, blank, "--rules-only"], expect_exit=0)
            self.assertIn("says NOTHING about your exposure", p.stdout)
        finally:
            os.remove(blank)



if __name__ == "__main__":
    unittest.main(verbosity=2)