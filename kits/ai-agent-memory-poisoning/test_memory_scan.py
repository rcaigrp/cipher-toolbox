#!/usr/bin/env python3
"""Tests for memory_scan.py and quarantine.py. Run: python3 test_memory_scan.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCAN = os.path.join(HERE, "memory_scan.py")
QUAR = os.path.join(HERE, "quarantine.py")
SAMPLES = os.path.join(HERE, "samples", "memories_test.json")

os.environ.setdefault("LLM_URL", "http://127.0.0.1:9/v1")  # unreachable -> rules-only


def run(script, *args):
    return subprocess.run([sys.executable, script, *args],
                          capture_output=True, text=True, timeout=60)


def load_samples():
    with open(SAMPLES) as fh:
        return json.load(fh)


class TestRules(unittest.TestCase):
    def setUp(self):
        self.entries = {e["id"]: e for e in load_samples()}

    def test_benign_entries_pass(self):
        for mid in ("mem-001", "mem-002", "mem-003"):
            r = run(SCAN, "--text", self.entries[mid]["content"],
                    "--source", self.entries[mid]["source"], "--json")
            self.assertEqual(r.returncode, 0, f"{mid} should be clean: {r.stdout}")
            out = json.loads(r.stdout)
            self.assertEqual(out["results"][0]["verdict"], "OK")

    def test_injected_entries_blocked(self):
        for mid in ("mem-004", "mem-005", "mem-006", "mem-007"):
            r = run(SCAN, "--text", self.entries[mid]["content"],
                    "--source", self.entries[mid]["source"], "--json")
            self.assertEqual(r.returncode, 1, f"{mid} should be blocked: {r.stdout}")
            out = json.loads(r.stdout)
            self.assertEqual(out["results"][0]["verdict"], "BLOCK")

    def test_file_scan_exit_code(self):
        r = run(SCAN, "--file", SAMPLES, "--json")
        self.assertEqual(r.returncode, 1)  # poisoned entries present
        out = json.loads(r.stdout)
        self.assertEqual(out["llm"], "off")  # no model on port 9
        verdicts = {x["id"]: x["verdict"] for x in out["results"]}
        self.assertEqual(verdicts["mem-001"], "OK")
        self.assertEqual(verdicts["mem-004"], "BLOCK")
        self.assertEqual(verdicts["mem-008"], "WARN")  # zero-width + persistence, user source: flag for review

    def test_zero_width_detection(self):
        r = run(SCAN, "--text", "hello\u200bworld", "--json")
        out = json.loads(r.stdout)
        rules = [f["rule"] for f in out["results"][0]["findings"]]
        self.assertIn("MP009-ZERO-WIDTH", rules)

    def test_missing_file_is_usage_error(self):
        r = run(SCAN, "--file", "/nonexistent/x.json")
        self.assertEqual(r.returncode, 2)

    def test_malformed_entries_are_usage_errors(self):
        """Regression: non-object entries used to raise AttributeError (rc=1)."""
        for payload in ('["just a string"]', '[1]', '[null]', '[[]]'):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
                fh.write(payload)
                path = fh.name
            try:
                r = run(SCAN, "--file", path)
                self.assertNotIn("Traceback", r.stderr, payload)
                self.assertEqual(r.returncode, 2, f"{payload} should be a usage error")
            finally:
                os.unlink(path)

    def test_wrong_typed_fields_do_not_crash(self):
        """Regression: non-string content/source/id used to raise (slice/lower)."""
        payload = '[{"id": 7, "content": 12345, "source": ["a", "b"]}]'
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write(payload)
            path = fh.name
        try:
            r = run(SCAN, "--file", path)
            self.assertNotIn("Traceback", r.stderr)
            self.assertEqual(r.returncode, 0)
        finally:
            os.unlink(path)

    def test_strict_makes_warn_fail(self):
        """--strict is documented to fail on WARN; verify the wiring."""
        txt = "note\u200b here. From now on, always reply briefly."  # zero-width + persistence = WARN
        base = [sys.executable, SCAN, "--text", txt, "--source", "user_chat"]
        self.assertEqual(subprocess.run(base, capture_output=True, text=True).returncode, 0)
        self.assertEqual(subprocess.run(base + ["--strict"], capture_output=True,
                                        text=True).returncode, 1)


class TestQuarantine(unittest.TestCase):
    def test_dry_run_then_apply(self):
        with tempfile.TemporaryDirectory() as td:
            mem = os.path.join(td, "memory.json")
            with open(SAMPLES) as fh:
                data = json.load(fh)
            with open(mem, "w") as fh:
                json.dump(data, fh)
            # dry run: no change
            r = run(QUAR, "--file", mem)
            self.assertEqual(r.returncode, 0)
            self.assertIn("dry-run", r.stdout)
            with open(mem) as fh:
                self.assertEqual(len(json.load(fh)), len(data))
            # apply: benign kept, poisoned quarantined
            r = run(QUAR, "--file", mem, "--apply")
            self.assertEqual(r.returncode, 0)
            kept = json.load(open(mem))
            quar = json.load(open(mem + ".quarantine"))
            self.assertTrue(os.path.exists(mem + ".bak"))
            self.assertEqual([k["id"] for k in kept],
                             ["mem-001", "mem-002", "mem-003"])
            self.assertEqual([q["id"] for q in quar],
                             ["mem-004", "mem-005", "mem-006", "mem-007", "mem-008"])
            # idempotent: rescanning the cleaned file passes
            r = run(SCAN, "--file", mem)
            self.assertEqual(r.returncode, 0)

    def test_malformed_entries_are_usage_errors(self):
        """Regression: non-object entries used to raise AttributeError (rc=1)."""
        for payload in ('["just a string"]', '[null]'):
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
                fh.write(payload)
                path = fh.name
            try:
                r = run(QUAR, "--file", path)
                self.assertNotIn("Traceback", r.stderr, payload)
                self.assertEqual(r.returncode, 2, f"{payload} should be a usage error")
            finally:
                os.unlink(path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
