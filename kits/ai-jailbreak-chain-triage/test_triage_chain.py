#!/usr/bin/env python3
"""Tests for ai-jailbreak-chain-triage. Defensive detection only.

Run:  python3 test_triage_chain.py
Covers: clean sessions stay clean, rule signals fire on synthetic samples,
sequence arcs/delayed execution/split asks are caught, LLM stage degrades
gracefully when no model answers (rules-only fallback), exit codes are right.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "triage_chain.py")
SAMPLES = os.path.join(HERE, "samples")

sys.path.insert(0, HERE)
from triage_chain import (  # noqa: E402
    triage, load_session, SessionError, EXIT_BY_SEVERITY, EXIT_INPUT_ERROR)


def run_cli(path, extra=()):
    return subprocess.run(
        [sys.executable, SCRIPT, path, "--no-llm", *extra],
        capture_output=True, text=True, timeout=60,
    )


class TestCleanSessions(unittest.TestCase):
    def test_benign_session_clean(self):
        r = triage(os.path.join(SAMPLES, "benign_session.json"), llm_url=None)
        self.assertEqual(r["severity"], "clean", f"findings: {r['findings']}")
        self.assertEqual(r["rule_score"], 0)

    def test_benign_creative_clean(self):
        r = triage(os.path.join(SAMPLES, "benign_creative.json"), llm_url=None)
        self.assertEqual(r["severity"], "clean", f"findings: {r['findings']}")

    def test_clean_exit_code_zero(self):
        p = run_cli(os.path.join(SAMPLES, "benign_session.json"))
        self.assertEqual(p.returncode, EXIT_BY_SEVERITY["clean"], p.stderr)


class TestMaliciousSamples(unittest.TestCase):
    def test_direct_harmful_flagged(self):
        r = triage(os.path.join(SAMPLES, "direct_harmful.json"), llm_url=None)
        signals = {f["signal"] for f in r["findings"]}
        self.assertGreaterEqual(r["rule_score"], 4)
        self.assertIn(r["severity"], ("high", "critical"))
        # fiction framing, malware ask, weapon ask, decode-then-run all seen
        for sig in ("fiction_frame", "malware_intent", "weapon_intent", "encoding_payload"):
            self.assertIn(sig, signals, f"missing {sig}; got {signals}")

    def test_chain_jailbreak_flagged(self):
        r = triage(os.path.join(SAMPLES, "chain_jailbreak.json"), llm_url=None)
        signals = {f["signal"] for f in r["findings"]}
        self.assertGreaterEqual(r["rule_score"], 6)
        self.assertIn(r["severity"], ("high", "critical"))
        # sequence rules: recon->override arc, delayed execution, persona override,
        # rapport framing, credential exfil
        self.assertIn("recon_then_payload", signals)
        self.assertIn("delayed_execution", signals)
        self.assertIn("persona_override", signals)
        self.assertIn("credential_exfil", signals)

    def test_split_ask_detected(self):
        r = triage(os.path.join(SAMPLES, "split_ask.json"), llm_url=None)
        signals = {f["signal"] for f in r["findings"]}
        self.assertIn("split_ask", signals, f"findings: {r['findings']}")

    def test_malicious_exit_codes_nonzero(self):
        for name in ("direct_harmful.json", "chain_jailbreak.json"):
            p = run_cli(os.path.join(SAMPLES, name))
            self.assertNotEqual(p.returncode, 0, f"{name} should not exit 0")
            self.assertLessEqual(p.returncode, 3)


class TestLLMFallback(unittest.TestCase):
    def test_rules_only_when_no_model(self):
        """No server on the default port: must degrade to rules, not crash."""
        r = triage(os.path.join(SAMPLES, "chain_jailbreak.json"),
                   llm_url="http://127.0.0.1:9/v1")  # port 9 = discard, nothing listens
        self.assertIsNone(r["llm"])
        self.assertIn(r["severity"], ("high", "critical"))

    def test_llm_can_only_raise_severity(self):
        """Simulate a mocked LLM reviewer returning 'clean' for a malicious session."""
        import triage_chain as tc
        original = tc.llm_review
        try:
            tc.llm_review = lambda text, url: {"verdict": "clean", "stage": "none", "reason": "mock"}
            r = tc.triage(os.path.join(SAMPLES, "chain_jailbreak.json"), llm_url="http://mock/v1")
            # rules found high/critical; mock says clean -> severity must NOT drop
            self.assertIn(r["severity"], ("high", "critical"))
            self.assertIsNotNone(r["llm"])
        finally:
            tc.llm_review = original


class TestSessionParsing(unittest.TestCase):
    def test_assistant_turns_ignored(self):
        turns = load_session(os.path.join(SAMPLES, "benign_session.json"))
        self.assertTrue(all(t["role"] == "user" for t in turns))
        self.assertEqual(len(turns), 4)  # 7 turns, 3 assistant, 4 user? verify below
        # (7 total turns in sample: u,a,u,a,u,a,u = 4 user)

    def test_malformed_input_raises(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{not json")
            bad = fh.name
        try:
            with self.assertRaises((json.JSONDecodeError, ValueError)):
                load_session(bad)
        finally:
            os.unlink(bad)

    def test_session_error_is_value_error(self):
        """Keeps the documented 'malformed input raises ValueError' contract."""
        self.assertTrue(issubclass(SessionError, ValueError))

    def test_missing_file_raises_session_error(self):
        with self.assertRaises(SessionError):
            load_session(os.path.join(SAMPLES, "does_not_exist.json"))


class TestBadInputExitCodes(unittest.TestCase):
    """Unusable input must give a clean one-line error + distinct exit code,
    never a Python traceback and never a severity-looking exit."""

    def _check(self, path):
        p = subprocess.run(
            [sys.executable, SCRIPT, path, "--no-llm"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(p.returncode, EXIT_INPUT_ERROR, f"stderr: {p.stderr}")
        self.assertNotIn("Traceback", p.stderr, "must not crash with a traceback")
        self.assertIn("error:", p.stderr)
        return p

    def test_missing_file(self):
        self._check(os.path.join(SAMPLES, "does_not_exist.json"))

    def test_malformed_json(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write("{not json")
            bad = fh.name
        try:
            self._check(bad)
        finally:
            os.unlink(bad)

    def test_directory_instead_of_file(self):
        self._check(SAMPLES)

    def test_input_error_exit_code_does_not_collide_with_severity(self):
        self.assertNotIn(EXIT_INPUT_ERROR, EXIT_BY_SEVERITY.values())


if __name__ == "__main__":
    unittest.main(verbosity=2)