#!/usr/bin/env python3
import subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).parent
SCRIPT = ROOT / "listener_diff.py"

BASE = "tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\nudp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*\n"
CUR_SAME = BASE
CUR_MORE = BASE + "tcp LISTEN 0 128 0.0.0.0:8080 0.0.0.0:*\n"
CUR_FEWER = "tcp LISTEN 0 128 127.0.0.1:22 0.0.0.0:*\n"

class TestDiff(unittest.TestCase):
    def run_diff(self, base, cur):
        with tempfile.TemporaryDirectory() as d:
            b = Path(d)/"b.txt"; c = Path(d)/"c.txt"
            b.write_text(base); c.write_text(cur)
            return subprocess.run([sys.executable, str(SCRIPT), str(b), str(c)],
                                  capture_output=True, text=True)
    def test_no_change(self):
        r = self.run_diff(BASE, CUR_SAME)
        self.assertEqual(r.returncode, 0); self.assertIn("No listener changes", r.stdout)
    def test_added(self):
        r = self.run_diff(BASE, CUR_MORE)
        self.assertEqual(r.returncode, 1); self.assertIn("ADDED tcp 0.0.0.0:8080", r.stdout)
    def test_removed(self):
        r = self.run_diff(BASE, CUR_FEWER)
        self.assertEqual(r.returncode, 1); self.assertIn("REMOVED udp 0.0.0.0:5353", r.stdout)
    def test_bad_input(self):
        with tempfile.TemporaryDirectory() as d:
            bad = Path(d)/"bad.txt"; bad.write_text("garbage\n")
            r = subprocess.run([sys.executable, str(SCRIPT), str(bad), str(bad)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 2)

if __name__ == "__main__":
    unittest.main()
