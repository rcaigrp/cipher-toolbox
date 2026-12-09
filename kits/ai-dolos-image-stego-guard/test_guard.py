#!/usr/bin/env python3
"""Test suite for ai-dolos-image-stego-guard. Run: python3 test_guard.py"""
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
GUARD = os.path.join(HERE, "guard.py")
SAMPLES = os.path.join(HERE, "samples")


class TestClassification(unittest.TestCase):
    def _scan(self, name):
        r = subprocess.run([sys.executable, GUARD, "scan",
                            os.path.join(SAMPLES, name), "--json"],
                           capture_output=True, text=True, timeout=60)
        return json.loads(r.stdout)[0], r.returncode

    def test_benign_photo_safe(self):
        rec, rc = self._scan("benign_photo.png")
        self.assertEqual(rec["verdict"], "SAFE")
        self.assertEqual(rc, 0)

    def test_benign_flat_safe(self):
        rec, rc = self._scan("benign_flat.png")
        self.assertEqual(rec["verdict"], "SAFE")
        self.assertEqual(rc, 0)

    def test_benign_noise_no_false_positive(self):
        rec, rc = self._scan("benign_noise.png")
        self.assertEqual(rec["verdict"], "SAFE")
        self.assertEqual(rc, 0)

    def test_lsb_stego_detected(self):
        rec, rc = self._scan("suspicious_stego_lsb.png")
        self.assertEqual(rec["verdict"], "MALICIOUS")
        kinds = [f["kind"] for f in rec["findings"]]
        self.assertIn("lsb_hidden_text", kinds)
        self.assertEqual(rc, 1)

    def test_text_chunk_detected(self):
        rec, rc = self._scan("suspicious_text_chunk.png")
        self.assertEqual(rec["verdict"], "MALICIOUS")
        kinds = [f["kind"] for f in rec["findings"]]
        self.assertIn("metadata_text_chunk", kinds)
        self.assertEqual(rc, 1)

    def test_dir_scan_exit_code(self):
        r = subprocess.run([sys.executable, GUARD, "scan", SAMPLES],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 1)  # dir contains malicious samples

    def test_missing_target_exit_2(self):
        r = subprocess.run([sys.executable, GUARD, "scan", "/nonexistent/xyz.png"],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 2)

    def test_llm_flag_falls_back_to_rules(self):
        # no model running on the default port: must degrade, not crash
        env = dict(os.environ, LLM_URL="http://127.0.0.1:9/v1")
        r = subprocess.run([sys.executable, GUARD, "scan",
                            os.path.join(SAMPLES, "suspicious_text_chunk.png"),
                            "--llm", "--json"],
                           capture_output=True, text=True, timeout=60, env=env)
        rec = json.loads(r.stdout)[0]
        self.assertEqual(rec["verdict"], "MALICIOUS")
        self.assertIsNone(rec.get("llm"))
        self.assertIn("llm unavailable", r.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=2)
