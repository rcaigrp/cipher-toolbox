#!/usr/bin/env python3
"""Tests for check_exposure.py - all offline; the probe path is exercised with a
mocked urlopen so no network contact happens in tests."""
import csv
import io
import os
import sys
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError, URLError

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import check_exposure as ce  # noqa: E402


class VersionRangeTests(unittest.TestCase):
    def test_fortiweb_affected(self):
        for v in ("8.0.2", "8.0.4", "8.0.5", "7.6.9", "7.4.13", "7.2.12"):
            self.assertTrue(any(ce.in_watch_range(v, r) for r in ce.WATCH_LIST["fortiweb"]), v)

    def test_fortiweb_unaffected(self):
        for v in ("8.0.1", "8.0.6", "7.6.4", "7.4.9"):
            self.assertFalse(any(ce.in_watch_range(v, r) for r in ce.WATCH_LIST["fortiweb"]), v)

    def test_wildcard(self):
        self.assertTrue(ce.in_watch_range("1.2.3", ("*", "*")))


class InventoryTests(unittest.TestCase):
    def _run(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write(text)
            path = fh.name
        try:
            return ce.check_inventory(path)
        finally:
            os.unlink(path)

    def test_flags_exposed_and_nonexposed(self):
        findings = self._run(
            "hostname,product,version,mgmt_exposed\n"
            "a,FortiWeb,8.0.4,yes\n"
            "b,FortiWeb,8.0.6,yes\n"
            "c,Cisco ASA,9.16,no\n")
        sev = {(f.area, f.severity, f.detail[:1]) for f in findings}
        self.assertIn(("inventory", "critical", "a"), sev)
        self.assertIn(("inventory", "high", "c"), sev)
        hosts_flagged = {f.detail.split(":")[0] for f in findings}
        self.assertEqual(hosts_flagged, {"a", "c"})  # b (8.0.6, patched) must not appear

    def test_unknown_product_ignored(self):
        self.assertEqual(self._run("h,PostgreSQL,16,yes\n"), [])


class ProbeTests(unittest.TestCase):
    def test_probe_200_flagged(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("http://127.0.0.1:9/admin\n")
            path = fh.name
        resp = mock.MagicMock()
        resp.__enter__.return_value.getcode.return_value = 200
        try:
            with mock.patch.object(ce, "urlopen", return_value=resp):
                findings = ce.check_probe_file(path)
        finally:
            os.unlink(path)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("200", findings[0].detail)

    def test_probe_unreachable_is_info(self):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("http://127.0.0.1:1/\n")
            path = fh.name
        try:
            with mock.patch.object(ce, "urlopen", side_effect=URLError("refused")):
                findings = ce.check_probe_file(path)
        finally:
            os.unlink(path)
        self.assertEqual(findings[0].severity, "info")


class MainTests(unittest.TestCase):
    def test_exit_codes(self):
        # 0 = nothing flagged: a clean inventory plus no local listeners.
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write("hostname,product,version,mgmt_exposed\nfw,FortiWeb,8.0.6,yes\n")
            clean = fh.name
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write("hostname,product,version,mgmt_exposed\nfw,FortiWeb,8.0.4,yes\n")
            dirty = fh.name
        try:
            with mock.patch.object(ce, "check_local_listeners", return_value=[]):
                self.assertEqual(ce.main(["--inventory", clean, "--skip-local"]), 0)
                # 1 = findings.
                self.assertEqual(ce.main(["--inventory", dirty, "--skip-local"]), 1)
                # 1 can also come from a local finding, with no inventory at all.
                with mock.patch.object(ce, "check_local_listeners",
                                       return_value=[ce.Finding("medium", "local", "x")]):
                    self.assertEqual(ce.main(["--inventory", clean]), 1)
        finally:
            os.unlink(clean)
            os.unlink(dirty)

    def test_no_input_is_usage_error(self):
        """README: exit 2 = usage error. Nothing to check is a usage error, and it
        must not raise."""
        with mock.patch.object(ce, "check_local_listeners", return_value=[]):
            self.assertEqual(ce.main([]), 2)

    def test_missing_input_file_is_usage_error(self):
        """A missing CSV must exit 2 with a message, not a traceback."""
        with mock.patch.object(ce, "check_local_listeners", return_value=[]):
            self.assertEqual(
                ce.main(["--inventory", "/nonexistent/nope.csv", "--skip-local"]), 2)

    def test_local_findings_do_not_depend_on_input(self):
        """--skip-local with an inventory still reports inventory findings."""
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
            fh.write("hostname,product,version,mgmt_exposed\nfw,FortiWeb,8.0.4,yes\n")
            path = fh.name
        try:
            self.assertEqual(ce.main(["--inventory", path, "--skip-local"]), 1)
        finally:
            os.unlink(path)


class ProductMatchingTests(unittest.TestCase):
    """Regression: product names are matched as words, not as substrings."""

    def test_fortiweb_is_not_swallowed_by_substring_match(self):
        # The old code lower-cased and underscored, then did `key in raw`, which
        # turned the bare product "FortiWeb" into the "fortiweb" watch-list entry.
        self.assertEqual(ce.match_watch_product("FortiWeb"), "fortiweb")
        self.assertEqual(ce.match_watch_product("FortiWeb 800F"), "fortiweb")
        self.assertEqual(ce.match_watch_product("FortiWeb-VM"), "fortiweb")

    def test_vendor_prefixed_names_reach_their_entry(self):
        self.assertEqual(ce.match_watch_product("Cisco ASA"), "asa")
        self.assertEqual(ce.match_watch_product("cisco_asa"), "asa")
        self.assertEqual(ce.match_watch_product("cisco-asa"), "asa")
        self.assertEqual(ce.match_watch_product("Cisco FTD"), "ftd")
        self.assertEqual(ce.match_watch_product("Ivanti Connect Secure"),
                         "ivanti_connect_secure")
        self.assertEqual(ce.match_watch_product("BIG-IP APM"), "bigip_apm")
        self.assertEqual(ce.match_watch_product("F5 BIG-IP APM"), "bigip_apm")

    def test_untracked_products_are_left_alone(self):
        for name in ("FortiGate", "FortiProxy", "pfSense", "unknown appliance", ""):
            self.assertNotIn(ce.match_watch_product(name), ce.WATCH_LIST, name)

    def test_inventory_flags_every_tracked_product_spelling(self):
        cases = {
            "FortiWeb,8.0.4,yes": "critical",
            "Cisco ASA,9.16,yes": "critical",
            "Cisco FTD,7.4.1,yes": "critical",
            "Ivanti Connect Secure,9.17,yes": "critical",
            "BIG-IP APM,17.1.2,yes": "critical",
            "FortiGate,7.6.3,yes": None,          # not on the watch list
        }
        for line, expected in cases.items():
            with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
                fh.write("hostname,product,version,mgmt_exposed\nh1,%s\n" % line)
                path = fh.name
            try:
                findings = ce.check_inventory(path)
            finally:
                os.unlink(path)
            if expected is None:
                self.assertEqual(findings, [], line)
            else:
                self.assertEqual(len(findings), 1, line)
                self.assertEqual(findings[0].severity, expected, line)


class ProbeHttpErrorTests(unittest.TestCase):
    """Regression: an HTTP error response still means the service answered."""

    def _probe(self, side_effect):
        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as fh:
            fh.write("http://gateway.example/admin\n")
            path = fh.name
        try:
            with mock.patch("check_exposure.urlopen", side_effect=side_effect):
                return ce.check_probe_file(path)
        finally:
            os.unlink(path)

    def test_http_error_401_is_reachable(self):
        err = HTTPError("http://gateway.example/admin", 401, "Unauthorized", {}, None)
        findings = self._probe(err)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "high")
        self.assertIn("401", findings[0].detail)
        self.assertIn("reachable", findings[0].detail)

    def test_http_error_404_is_info(self):
        err = HTTPError("http://gateway.example/admin", 404, "Not Found", {}, None)
        findings = self._probe(err)
        self.assertEqual(findings[0].severity, "info")
        self.assertIn("404", findings[0].detail)

    def test_connection_error_stays_unreachable_info(self):
        findings = self._probe(URLError("refused"))
        self.assertEqual(findings[0].severity, "info")
        self.assertIn("not reachable", findings[0].detail)


if __name__ == "__main__":
    unittest.main(verbosity=2)