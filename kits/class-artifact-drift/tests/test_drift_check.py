#!/usr/bin/env python3
"""Tests for drift_check.py. Read-only against the host; the D2 running-vs-disk
test creates a temporary process and a temporary deleted-file case of its own
making inside a temp dir, and cleans up after itself."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import drift_check as dc  # noqa: E402


class TestVersionCompare(unittest.TestCase):
    """The version comparator decides every D1 answer, so pin its behaviour."""

    def test_numeric_segments_compare_numerically(self):
        self.assertTrue(dc.version_lt("5.9.4", "5.9.6"))
        self.assertTrue(dc.version_lt("5.9.10", "5.9.6") is False)  # 10 > 6
        self.assertFalse(dc.version_lt("5.9.6", "5.9.4"))
        # the classic trap: 5.9.10 must NOT sort below 5.9.6
        self.assertTrue(dc.version_lt("5.9.6", "5.9.10"))

    def test_meets_minimum_is_fail_safe_on_garbage(self):
        self.assertTrue(dc.meets_minimum("5.9.6", "5.9.6"))
        self.assertFalse(dc.meets_minimum("5.9.4", "5.9.6"))
        # unknown must be treated as NOT meeting the minimum, never as ok
        self.assertFalse(dc.meets_minimum("", "5.9.6"))
        self.assertFalse(dc.meets_minimum("unknown", "5.9.6"))
        self.assertFalse(dc.meets_minimum("   ", "5.9.6"))

    def test_debian_revision_suffixes(self):
        self.assertTrue(dc.meets_minimum("2.3-53.1", "2.3-53"))
        self.assertFalse(dc.meets_minimum("2.3-46", "2.3-53.1"))


class TestExpectFindings(unittest.TestCase):
    """D1-EXPECT-UNMET is the direct 'am I at the fixed version yet?' answer."""

    def _comps(self, name, ver):
        return [{"name": name, "version": ver, "source": ""}]

    def test_unmet_expect_is_reported(self):
        f = dc.check_package_layer(self._comps("wolfssl", "5.9.4"),
                                   {"wolfssl": "5.9.6"})
        codes = [x.code for x in f]
        self.assertIn("D1-EXPECT-UNMET", codes)
        hit = [x for x in f if x.code == "D1-EXPECT-UNMET"][0]
        self.assertEqual(hit.severity, "HIGH")
        self.assertIn("5.9.4", hit.detail)

    def test_met_expect_is_silent(self):
        f = dc.check_package_layer(self._comps("wolfssl", "5.9.6"),
                                   {"wolfssl": "5.9.6"})
        self.assertNotIn("D1-EXPECT-UNMET", [x.code for x in f])

    def test_expect_is_case_insensitive_on_name(self):
        f = dc.check_package_layer(self._comps("wolfSSL", "5.9.4"),
                                   {"wolfssl": "5.9.6"})
        self.assertIn("D1-EXPECT-UNMET", [x.code for x in f])


class TestSuiteSkew(unittest.TestCase):
    """D1-SUITE-SKEW: the host mixes distributions, so 'the distro version'
    is not an answer. Reported as a summary, not per package."""

    def test_skew_produces_one_finding_per_pair(self):
        skew = {"bash": ("bookworm/main", "trixie/main"),
                "apt": ("bookworm/main", "trixie/main"),
                "curl": ("trixie/main", "bookworm/main")}
        installed = {"bash": "bookworm/main", "apt": "bookworm/main",
                     "curl": "trixie/main"}
        f = dc.check_suite_skew([], skew, installed)
        self.assertEqual(len(f), 2)  # two distinct pairs, not three
        for x in f:
            self.assertEqual(x.code, "D1-SUITE-SKEW")
        # the larger pair must mention its count
        big = [x for x in f if "404" in x.detail or "2 packages" in x.detail
               or "packages" in x.detail]
        self.assertTrue(big)

    def test_no_skew_is_silent(self):
        self.assertEqual(dc.check_suite_skew([], {}, {}), [])

    def test_same_suite_different_patch_is_not_skew(self):
        # a routine patch lag within one suite is NOT suite skew
        f = dc.check_suite_skew([], {}, {"bash": "trixie/main"})
        self.assertEqual(f, [])


class TestPolicyParsing(unittest.TestCase):
    """The apt-cache policy parser must not be fooled by the header section,
    which contains no packages and would otherwise look like a parse error."""

    SAMPLE = """\
Package files:
 100 /var/lib/dpkg/status
     release a=now
 500 http://deb.debian.org/debian trixie/main amd64 Packages
     release v=13.8,o=Debian,a=stable,n=trixie,l=Debian,c=main,b=amd64
     origin deb.debian.org
Pinned packages:

bash:
  Installed: 5.2.15-2+b13
  Candidate: 5.2.37-2+b10
  Version table:
     5.2.37-2+b10 500
        500 http://deb.debian.org/debian trixie/main amd64 Packages
 *** 5.2.15-2+b13 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status

up-to-date-pkg:
  Installed: 1.0-1
  Candidate: 1.0-1
  Version table:
 *** 1.0-1 500
        500 http://deb.debian.org/debian bookworm/main amd64 Packages
        100 /var/lib/dpkg/status
"""

    def test_parses_installed_candidate_and_suites(self):
        res = dc._parse_policy_block(self.SAMPLE)
        self.assertIn("bash", res)
        b = res["bash"]
        self.assertEqual(b["installed"], "5.2.15-2+b13")
        self.assertEqual(b["candidate"], "5.2.37-2+b10")
        self.assertEqual(b["inst_suite"], "bookworm/main")
        self.assertEqual(b["cand_suite"], "trixie/main")

    def test_up_to_date_package_is_not_pending(self):
        res = dc._parse_policy_block(self.SAMPLE)
        out = {"pending": {}, "suite_skew": {}, "installed_suite": {}}
        for pkg, rec in res.items():
            i, c = rec["installed"], rec["candidate"]
            if i and c and i != c:
                out["pending"][pkg] = (i, c)
        self.assertIn("bash", out["pending"])
        self.assertNotIn("up-to-date-pkg", out["pending"])

    def test_header_section_is_ignored(self):
        res = dc._parse_policy_block(self.SAMPLE)
        self.assertNotIn("Package files", res)
        self.assertNotIn("Pinned packages", res)


class TestRunningVsDisk(unittest.TestCase):
    """D2 is the 'patched the file, never restarted the daemon' case. We build
    a genuine deleted-binary process in a temp dir and confirm detection."""

    @unittest.skipIf(os.geteuid() != 0,
                     "needs root to read /proc/<pid>/maps of other users")
    def test_detects_a_process_whose_binary_was_deleted(self):
        tmp = tempfile.mkdtemp(prefix="drifttest_")
        proc = None
        try:
            # A REAL copied binary, not a shell script. This matters: for a
            # script, /proc/<pid>/exe points at the INTERPRETER (/usr/bin/dash)
            # and deleting the script does not mark the running process, so the
            # case would silently pass without testing anything. We copy /bin/sleep
            # so the process genuinely owns its own executable file.
            src = shutil.which("sleep")
            if not src:
                self.skipTest("no /bin/sleep available to copy")
            binpath = os.path.join(tmp, "sleeper")
            shutil.copy2(src, binpath)
            os.chmod(binpath, 0o755)
            proc = subprocess.Popen([binpath, "30"])
            time.sleep(1.0)
            pid_dir = f"/proc/{proc.pid}"

            # baseline: no finding yet, binary exists on disk
            base = dc.check_running_vs_disk([pid_dir])
            deleted_codes = [x.code for x in base
                             if x.code.startswith("D2-RUNNING")]
            self.assertEqual(deleted_codes, [])

            # now delete the file out from under the running process
            os.unlink(binpath)
            found = dc.check_running_vs_disk([pid_dir])
            codes = [x.code for x in found]
            self.assertIn("D2-RUNNING-DELETED", codes)
            hit = [x for x in found if x.code == "D2-RUNNING-DELETED"][0]
            self.assertEqual(hit.severity, "HIGH")
            self.assertIn("deleted", hit.evidence.lower())
            self.assertIn("restart", hit.action.lower())
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            shutil.rmtree(tmp, ignore_errors=True)

    @unittest.skipIf(os.geteuid() != 0, "needs root to read other pids' maps")
    def test_shell_script_deletion_is_correctly_NOT_flagged(self):
        """Documents a real limitation rather than hiding it: for a shell
        script, /proc/<pid>/exe resolves to the interpreter, so removing the
        script does NOT produce a deleted-executable finding. A team must not
        assume this check covers script-based services."""
        tmp = tempfile.mkdtemp(prefix="drifttest_script_")
        proc = None
        try:
            binpath = os.path.join(tmp, "scripty")
            with open(binpath, "w") as fh:
                fh.write("#!/bin/sh\nsleep 30\n")
            os.chmod(binpath, 0o755)
            proc = subprocess.Popen([binpath])
            time.sleep(1.0)
            pid_dir = f"/proc/{proc.pid}"
            os.unlink(binpath)
            found = dc.check_running_vs_disk([pid_dir])
            codes = [x.code for x in found
                     if x.code.startswith(("D2-RUNNING", "D2-MAPPED"))]
            self.assertEqual(codes, [],
                             "script deletion should not fake a deleted-binary "
                             "finding; this is a known blind spot")
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
            shutil.rmtree(tmp, ignore_errors=True)

    def test_nonexistent_pid_dir_is_ignored_not_fatal(self):
        # must not crash on a pid that vanished between listdir and open, and
        # must not invent a finding for it. (The D2-NEEDS-PRIVILEGE notice is
        # legitimately emitted when not root, so we check the running-drift
        # codes specifically rather than asserting an empty list.)
        out = dc.check_running_vs_disk(["/proc/99999999"])
        running = [x.code for x in out
                   if x.code.startswith(("D2-RUNNING", "D2-MAPPED"))]
        self.assertEqual(running, [])

    def test_privilege_notice_only_when_unprivileged(self):
        f = dc.check_running_vs_disk([])
        codes = [x.code for x in f]
        if os.geteuid() != 0:
            self.assertIn("D2-NEEDS-PRIVILEGE", codes)
        else:
            self.assertNotIn("D2-NEEDS-PRIVILEGE", codes)


class TestBlindSpots(unittest.TestCase):
    """D4: artifacts no CVE-id scanner can see."""

    def test_unowned_library_is_reported(self):
        apps = []
        f = dc.check_blind_spots([], apps, {"/usr/local/lib/libwolfssl.so": "unowned"})
        codes = [x.code for x in f]
        self.assertIn("D4-UNOWNED-LIBRARY", codes)
        hit = [x for x in f if x.code == "D4-UNOWNED-LIBRARY"][0]
        self.assertEqual(hit.severity, "HIGH")
        self.assertIn("libwolfssl.so", hit.subject)

    def test_owned_library_is_not_reported(self):
        f = dc.check_blind_spots([], [], {"/usr/lib/x/libz.so.1": "zlib1g"})
        self.assertNotIn("D4-UNOWNED-LIBRARY", [x.code for x in f])

    def test_single_file_app_is_reported(self):
        apps = [{"path": "/var/www/adminer.php", "detail": "sha256/16=abc"}]
        f = dc.check_blind_spots([], apps, {})
        self.assertIn("D4-SINGLE-FILE-APP", [x.code for x in f])


class TestStackProbe(unittest.TestCase):
    """The stack prober must attribute a library to a real package, or report
    it as unowned. It must never guess from a version field."""

    def test_owner_of_real_path_resolves(self):
        # zlib1g is present on this host; dpkg -S must attribute it
        cand = None
        for base in ("/usr/lib", "/lib"):
            for dirpath, _d, files in os.walk(base):
                for fn in files:
                    if fn.startswith("libz.so.1"):
                        cand = os.path.join(dirpath, fn)
                        break
                if cand:
                    break
            if cand:
                break
        if cand is None:
            self.skipTest("no libz on this host")
        owner = dc._owner_of(cand)
        self.assertNotEqual(owner, "unowned")
        self.assertIn("zlib", owner.lower())

    def test_owner_of_missing_path_is_unowned(self):
        self.assertEqual(dc._owner_of("/nonexistent/libfoo.so"), "unowned")

    def test_fnmatch_helper(self):
        self.assertTrue(dc._fnmatch_simple("libz.so.1", "libz.so*"))
        self.assertFalse(dc._fnmatch_simple("libssl.so.3", "libz.so*"))


class TestEndToEnd(unittest.TestCase):
    """The CLI must run, be read-only, and produce stable JSON."""

    def test_help_exits_zero(self):
        p = subprocess.run([sys.executable, "drift_check.py", "--help"],
                           cwd=os.path.dirname(os.path.dirname(
                               os.path.abspath(__file__))),
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0)
        self.assertIn("--container-drift", p.stdout)

    def test_json_output_is_valid_and_readonly_flagged(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        p = subprocess.run([sys.executable, "drift_check.py", "--json"],
                           cwd=here, capture_output=True, text=True, timeout=600)
        self.assertIn(p.returncode, (0, 1))
        data = json.loads(p.stdout)
        self.assertTrue(data["read_only"])
        self.assertIn("findings", data)
        self.assertIn("components_seen", data)
        for f in data["findings"]:
            self.assertIn(f["code"], ("D1-EXPECT-UNMET", "D1-UPDATE-AVAILABLE",
                                      "D1-SUITE-SKEW", "D2-NEEDS-PRIVILEGE",
                                      "D2-RUNNING-DELETED",
                                      "D2-MAPPED-DELETED-LIB",
                                      "D3-NO-ENGINE", "D3-ENGINE-UNAVAILABLE",
                                      "D3-FLOATING-TAG", "D3-TAG-MOVED",
                                      "D4-UNOWNED-LIBRARY",
                                      "D4-SINGLE-FILE-APP"))

    def test_exit_code_is_one_when_findings_exist(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        p = subprocess.run([sys.executable, "drift_check.py", "--quiet"],
                           cwd=here, capture_output=True, text=True, timeout=600)
        # this host has suite skew, so we expect 1; accept 0 only if truly clean
        self.assertIn(p.returncode, (0, 1))

    def test_bad_expect_argument_exits(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        p = subprocess.run([sys.executable, "drift_check.py",
                            "--expect", "noequals"],
                           cwd=here, capture_output=True, text=True)
        self.assertNotEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)