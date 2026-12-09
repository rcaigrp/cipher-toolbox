#!/usr/bin/env python3
"""Tests for checks/check_exposure.py (the sandbox-escape broker exposure check).

Run:  python3 tests/test_check_exposure.py
These tests are read-only w.r.t. the host: they plant files in a temp dir and
monkeypatch subprocess calls. They never start a container and never attempt an escape.
"""
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "checks"))
import check_exposure as ce  # noqa: E402


def make_tar_with_device(path, devname="/dev/cuse", major=10, minor=200):
    """Create a tar containing one character device node, plus a normal file."""
    with tarfile.open(path, "w:") as tf:
        info = tarfile.TarInfo("README")
        data = b"hello"
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
        di = tarfile.TarInfo(devname)
        di.type = tarfile.CHRTYPE
        di.devmajor = major
        di.devminor = minor
        di.mode = 0o600
        tf.addfile(di)


class VersionTests(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(ce.parse_version("runc version 1.1.11"), (1, 1, 11))
        self.assertEqual(ce.parse_version("crun version 1.8.1"), (1, 8, 1))
        self.assertEqual(ce.parse_version("1.2"), (1, 2, 0))
        self.assertIsNone(ce.parse_version("no digits here"))

    def test_runc_pre_fix_detected(self):
        # CVE-2024-21626 fixed in 1.1.12; 1.1.11 and earlier must be flagged.
        self.assertTrue(ce.version_lt(ce.parse_version("1.1.11"), ce.RUNC_FIXED))
        self.assertTrue(ce.version_lt(ce.parse_version("1.0.0-rc6"), ce.RUNC_FIXED))
        self.assertFalse(ce.version_lt(ce.parse_version("1.1.12"), ce.RUNC_FIXED))
        self.assertFalse(ce.version_lt(ce.parse_version("1.2.0"), ce.RUNC_FIXED))

    def test_runc_flagged_when_old(self):
        """check_runtimes must raise HIGH for an old runc."""
        findings = []
        orig_which, orig_run = ce.which, ce.run
        ce.which = lambda n: "/usr/sbin/runc" if n == "runc" else None
        ce.run = lambda cmd, timeout=15: (0, "runc version 1.1.11\n", "")
        try:
            ce.check_runtimes(findings)
        finally:
            ce.which, ce.run = orig_which, orig_run
        highs = [f for f in findings if f.severity == "HIGH"]
        self.assertEqual(len(highs), 1, f"expected one HIGH, got {[f.title for f in findings]}")
        self.assertIn("CVE-2024-21626", highs[0].detail)

    def test_runc_clean_when_new(self):
        findings = []
        orig_which, orig_run = ce.which, ce.run
        ce.which = lambda n: "/usr/sbin/runc" if n == "runc" else None
        ce.run = lambda cmd, timeout=15: (0, "runc version 1.1.12\n", "")
        try:
            ce.check_runtimes(findings)
        finally:
            ce.which, ce.run = orig_which, orig_run
        self.assertEqual([f for f in findings if f.severity == "HIGH"], [])


class DeviceNodeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sandbox-escape-test-")
        os.chmod(self.tmp, 0o755)

    def tearDown(self):
        # remove any device nodes we planted
        for name in os.listdir(self.tmp):
            p = os.path.join(self.tmp, name)
            try:
                if os.path.lexists(p) and (stat.S_ISCHR(os.lstat(p).st_mode) or stat.S_ISBLK(os.lstat(p).st_mode)):
                    os.unlink(p)
                elif os.path.isdir(p):
                    import shutil
                    shutil.rmtree(p, ignore_errors=True)
            except OSError:
                pass

    def test_cuse_node_is_high(self):
        """A planted /dev/cuse-shaped node must produce a HIGH R5 finding."""
        node = os.path.join(self.tmp, "cuse")
        try:
            os.mknod(node, stat.S_IFCHR | 0o600, os.makedev(10, 200))
        except (PermissionError, AttributeError) as e:
            self.skipTest(f"cannot create device node without privileges: {e}")
        findings = []
        ce.check_device_nodes(findings, [self.tmp])
        highs = [f for f in findings if f.severity == "HIGH"]
        self.assertEqual(len(highs), 1, f"expected 1 HIGH, got {[f.title for f in findings]}")
        self.assertIn("CVE-2026-96812", highs[0].detail)

    def test_unlisted_device_is_medium(self):
        node = os.path.join(self.tmp, "mysterydev")
        try:
            os.mknod(node, stat.S_IFCHR | 0o600, os.makedev(99, 1))
        except (PermissionError, AttributeError) as e:
            self.skipTest(f"cannot create device node without privileges: {e}")
        findings = []
        ce.check_device_nodes(findings, [self.tmp])
        meds = [f for f in findings if f.severity == "MEDIUM"]
        self.assertEqual(len(meds), 1)
        self.assertEqual([f for f in findings if f.severity == "HIGH"], [])

    def test_no_devices_is_info(self):
        plain = os.path.join(self.tmp, "plain")
        os.makedirs(plain, exist_ok=True)
        with open(os.path.join(plain, "f"), "w") as fh:
            fh.write("x")
        findings = []
        ce.check_device_nodes(findings, [plain])
        self.assertTrue(all(f.severity == "INFO" for f in findings),
                        f"expected only INFO, got {[f.severity for f in findings]}")

    # The three tests above need privileges to mknod a real node and skip otherwise, so
    # on an ordinary non-root host the whole R5 HIGH path would go untested. These run
    # anywhere: they hand check_device_nodes a fake lstat that reports device nodes,
    # exercising the same severity logic. Nothing is created on the host.
    @staticmethod
    def _fake_lstat(nodes):
        """Return an lstat stand-in: paths in `nodes` look like char/block devices."""
        class FakeStat:
            def __init__(self, mode, rdev):
                self.st_mode = mode
                self.st_rdev = rdev
        table = {p: FakeStat(m, d) for p, m, d in nodes}
        # paths not listed fall through to the real lstat (a real file is never a device node)
        return lambda p: table[p] if p in table else os.lstat(p)

    def test_cuse_node_is_high_without_privileges(self):
        """R5 HIGH for a /dev/cuse-shaped node, via injected lstat (no root needed)."""
        plain = os.path.join(self.tmp, "plain")
        os.makedirs(plain, exist_ok=True)
        node = os.path.join(plain, "cuse")
        open(os.path.join(plain, "f"), "w").write("x")
        findings = []
        ce.check_device_nodes(
            findings, [plain],
            lstat=self._fake_lstat([(node, stat.S_IFCHR | 0o600, os.makedev(10, 200))]))
        highs = [f for f in findings if f.severity == "HIGH"]
        self.assertEqual(len(highs), 1, f"expected 1 HIGH, got {[f.severity for f in findings]}")
        self.assertIn("CVE-2026-96812", highs[0].detail)

    def test_unlisted_device_is_medium_without_privileges(self):
        plain = os.path.join(self.tmp, "plain2")
        os.makedirs(plain, exist_ok=True)
        node = os.path.join(plain, "mysterydev")
        open(os.path.join(plain, "f"), "w").write("x")
        findings = []
        ce.check_device_nodes(
            findings, [plain],
            lstat=self._fake_lstat([(node, stat.S_IFCHR | 0o600, os.makedev(99, 1))]))
        self.assertEqual(len([f for f in findings if f.severity == "MEDIUM"]), 1)
        self.assertEqual([f for f in findings if f.severity == "HIGH"], [])

    def test_no_devices_is_info_without_privileges(self):
        plain = os.path.join(self.tmp, "plain3")
        os.makedirs(plain, exist_ok=True)
        plainfile = os.path.join(plain, "f")
        open(plainfile, "w").write("x")
        findings = []
        ce.check_device_nodes(
            findings, [plain],
            lstat=self._fake_lstat([(plainfile, stat.S_IFREG | 0o644, 0)]))
        self.assertTrue(all(f.severity == "INFO" for f in findings),
                        f"expected only INFO, got {[f.severity for f in findings]}")


class ImageScanTests(unittest.TestCase):
    """Positive path: an image whose layers contain a /dev/cuse node must be HIGH."""

    def _fake_engine(self, tar_path):
        """Return a fake run() that fakes `image inspect` and `image save -o`."""
        def fake_run(cmd, timeout=15):
            if "inspect" in cmd:
                return (0, "sha256:" + "a" * 64, "")
            if "save" in cmd:
                dest = cmd[cmd.index("-o") + 1]
                with open(tar_path, "rb") as src, open(dest, "wb") as dst:
                    dst.write(src.read())
                return (0, "", "")
            return (1, "", "unexpected command")
        return fake_run

    def test_image_with_cuse_is_high(self):
        tmpdir = tempfile.mkdtemp(prefix="sandbox-escape-img-")
        tar_path = os.path.join(tmpdir, "layer.tar")
        make_tar_with_device(tar_path, "/dev/cuse", 10, 200)
        findings = []
        orig = ce.run
        ce.run = self._fake_engine(tar_path)
        try:
            ce.scan_images(findings, ["evil:latest"], "podman")
        finally:
            ce.run = orig
        highs = [f for f in findings if f.severity == "HIGH"]
        self.assertEqual(len(highs), 1, f"expected 1 HIGH, got {[(f.severity,f.title) for f in findings]}")
        self.assertIn("/dev/cuse", highs[0].detail)
        self.assertIn("CVE-2026-96812", highs[0].detail)

    def test_image_without_devices_is_info(self):
        tmpdir = tempfile.mkdtemp(prefix="sandbox-escape-img2-")
        tar_path = os.path.join(tmpdir, "clean.tar")
        with tarfile.open(tar_path, "w:") as tf:
            info = tarfile.TarInfo("README")
            info.size = 5
            tf.addfile(info, io.BytesIO(b"hello"))
        findings = []
        orig = ce.run
        ce.run = self._fake_engine(tar_path)
        try:
            ce.scan_images(findings, ["clean:latest"], "podman")
        finally:
            ce.run = orig
        self.assertEqual([f for f in findings if f.severity in ("HIGH", "MEDIUM")], [])
        self.assertTrue(any("clean of device nodes" in f.title for f in findings))


class ControlSocketTests(unittest.TestCase):
    def test_missing_socket_no_finding(self):
        findings = []
        ce.check_control_sockets(findings, exists=lambda p: False, statf=lambda p: os.stat(p))
        self.assertEqual(findings, [])

    def test_world_writable_socket_is_critical(self):
        # Use a real temp file so the mode bits are genuine; inject probes instead of
        # monkeypatching os globally (patching os.stat breaks tempfile internals).
        tmpdir = tempfile.mkdtemp(prefix="sandbox-escape-sock-")
        sock = os.path.join(tmpdir, "docker.sock")
        open(sock, "wb").close()
        os.chmod(sock, 0o666)
        findings = []
        # only the docker.sock path "exists"; every probe resolves to the planted file
        ce.check_control_sockets(findings,
                                 exists=lambda p: p == "/var/run/docker.sock",
                                 statf=lambda p: os.stat(sock))
        crit = [f for f in findings if f.severity == "CRITICAL"]
        self.assertEqual(len(crit), 1, f"expected 1 CRITICAL, got {[(f.severity,f.title) for f in findings]}")
        self.assertIn("docker.sock", crit[0].detail)

    def test_root_owned_socket_is_high_not_critical(self):
        tmpdir = tempfile.mkdtemp(prefix="sandbox-escape-sock2-")
        sock = os.path.join(tmpdir, "containerd.sock")
        open(sock, "wb").close()
        os.chmod(sock, 0o600)
        findings = []
        ce.check_control_sockets(findings,
                                 exists=lambda p: p == "/run/containerd/containerd.sock",
                                 statf=lambda p: os.stat(sock))
        self.assertEqual([f for f in findings if f.severity == "CRITICAL"], [])
        self.assertEqual(len([f for f in findings if f.severity == "HIGH"]), 1)


class ReportingTests(unittest.TestCase):
    def test_finding_line_format(self):
        f = ce.Finding("R5", "HIGH", "t", "d", evidence=["e1"], action="a")
        line = f.line()
        self.assertIn("HIGH", line)
        self.assertIn("R5", line)
        self.assertIn("e1", line)
        self.assertIn("a", line)

    def test_severity_order(self):
        self.assertLess(ce.SEVERITY_ORDER["CRITICAL"], ce.SEVERITY_ORDER["HIGH"])
        self.assertLess(ce.SEVERITY_ORDER["HIGH"], ce.SEVERITY_ORDER["MEDIUM"])


class HostReadOnlyTests(unittest.TestCase):
    def test_main_exit_code_zero_on_clean_and_json_valid(self):
        """End-to-end: the check runs and exits 0 or 1, and --json is valid JSON."""
        here = os.path.dirname(os.path.abspath(__file__))
        script = os.path.join(here, "..", "checks", "check_exposure.py")
        p = subprocess.run([sys.executable, script, "--device-roots", "/nonexistent-dir-xyz",
                            "--no-daemons", "--json"], capture_output=True, text=True, timeout=180)
        self.assertIn(p.returncode, (0, 1), f"unexpected rc {p.returncode}: {p.stderr[:400]}")
        data = json.loads(p.stdout)
        self.assertIsInstance(data, list)
        self.assertTrue(all({"check", "severity", "title", "detail"} <= set(d) for d in data))

    def test_main_flags_high_on_planted_cuse(self):
        """End-to-end: a planted cuse node under the scanned root makes exit code 1."""
        here = os.path.dirname(os.path.abspath(__file__))
        script = os.path.join(here, "..", "checks", "check_exposure.py")
        tmpdir = tempfile.mkdtemp(prefix="sandbox-escape-e2e-")
        node = os.path.join(tmpdir, "cuse")
        try:
            os.mknod(node, stat.S_IFCHR | 0o600, os.makedev(10, 200))
        except (PermissionError, AttributeError) as e:
            self.skipTest(f"cannot create device node: {e}")
        try:
            p = subprocess.run([sys.executable, script, "--device-roots", tmpdir,
                                "--no-daemons", "--json"], capture_output=True, text=True, timeout=180)
            self.assertEqual(p.returncode, 1, f"expected exit 1, got {p.returncode}: {p.stdout[:300]}")
            data = json.loads(p.stdout)
            self.assertTrue(any(d["severity"] == "HIGH" and d["check"] == "R5" for d in data))
        finally:
            try:
                os.unlink(node)
            except OSError:
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
