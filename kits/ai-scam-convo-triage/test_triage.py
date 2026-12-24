#!/usr/bin/env python3
"""test_triage.py — self-test for the scam-conversation triage kit.

Runs fully offline: spins up a throwaway mock OpenAI-compatible endpoint on
127.0.0.1, checks the rules layer, the LLM merge path, the dead-endpoint
fallback, JSON output, and exit codes. Exits non-zero on any failure.
"""
import contextlib
import io
import json
import sys
import os
import subprocess
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

sys.path.insert(0, ".")
import triage

SAMPLES = "samples"


class MockLLMHandler(BaseHTTPRequestHandler):
    """Mock /v1/chat/completions: 'scam' if the thread mentions gift cards,
    otherwise 'benign'. Records the prompts it saw."""
    seen_prompts = []

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        req = json.loads(self.rfile.read(n))
        user = req["messages"][-1]["content"]
        MockLLMHandler.seen_prompts.append(user)
        verdict = "scam" if "gift card" in user.lower() else "benign"
        body = json.dumps({"choices": [{"message": {"content": json.dumps(
            {"verdict": verdict, "confidence": 90,
             "reasons": ["mock: payment-indicator language"]})}}]})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *a):
        pass


def run_triage(target, **kw):
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = triage.triage(target, as_json=True, **kw)
    return rc, json.loads(buf.getvalue()), buf.getvalue()


class TestScamTriage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), MockLLMHandler)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.base = f"http://127.0.0.1:{cls.port}/v1"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    # ---- rules layer ------------------------------------------------------
    def test_rules_flag_all_malicious_samples(self):
        rc, out, _ = run_triage(SAMPLES, use_llm=False)
        self.assertEqual(rc, 1)
        self.assertEqual(out["flagged"], 3)
        by_thread = {t["thread"]: t for t in out["results"]}
        for name in ("malicious_emergency_family.txt", "malicious_pig_butchering.txt",
                     "malicious_romance_investment"):
            self.assertIn(by_thread[name]["verdict"], ("suspicious", "flag"), name)

    def test_rules_clean_benign_samples(self):
        rc, out, _ = run_triage(SAMPLES, use_llm=False)
        by_thread = {t["thread"]: t for t in out["results"]}
        for name in ("benign_colleagues.txt", "benign_family.txt", "benign_vendor.txt"):
            self.assertEqual(by_thread[name]["verdict"], "clean", name)
            self.assertEqual(by_thread[name]["score"], 0, name)

    def test_specific_indicator_ids_fire(self):
        score, findings = triage.scan_rules(
            "I made guaranteed returns on binance, gift cards only, act now.")
        ids = {f["id"] for f in findings}
        self.assertIn("guaranteed-returns", ids)
        self.assertIn("crypto-pitch", ids)
        self.assertIn("gift-card-payment", ids)
        self.assertIn("urgency-pressure", ids)
        self.assertGreaterEqual(score, 8)

    def test_benign_investment_news_is_clean(self):
        # talk about markets/investing WITHOUT scam markers must not flag
        score, findings = triage.scan_rules(
            "The market dipped today, my index fund is down 2% this quarter. "
            "I'll hold long term.")
        self.assertEqual(score, 0, findings)

    # ---- LLM layer --------------------------------------------------------
    def test_llm_endpoint_used_and_merged(self):
        MockLLMHandler.seen_prompts.clear()
        rc, out, _ = run_triage(SAMPLES, use_llm=True, llm_url=self.base)
        self.assertTrue(out["llm_answered"])
        self.assertGreater(len(MockLLMHandler.seen_prompts), 0)
        # gift-card threads got the mock "scam" verdict attached
        flagged = [t for t in out["results"] if t["llm"] and t["llm"]["verdict"] == "scam"]
        self.assertEqual(len(flagged), 3)

    # ---- regressions for review fixes ----

    def test_malformed_jsonl_is_not_silently_dropped(self):
        """A .jsonl with a corrupt line must fail loudly, not scan 'clean'."""
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "partial.jsonl")
            with open(p, "w") as fh:
                fh.write("this is not json at all\n")
                fh.write(json.dumps({"thread": "t1", "role": "a", "text": "hi"}) + "\n")
            with self.assertRaises(triage.MalformedJSONL):
                list(triage.iter_input(p))
            # and the CLI turns that into exit code 2
            proc = subprocess.run([sys.executable, "triage.py", p, "--no-llm"],
                                  capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2)
            self.assertIn("not valid JSON", proc.stderr)

    def test_min_score_controls_exit_code(self):
        """--min-score is honoured: unreachable score -> 0, reachable -> 1."""
        base = os.path.abspath(SAMPLES)
        proc = subprocess.run([sys.executable, "triage.py", base, "--no-llm",
                               "--min-score", "999"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0)   # nothing that high
        proc = subprocess.run([sys.executable, "triage.py", base, "--no-llm",
                               "--min-score", "1"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)   # everything flagged is >= 1
        # default (no --min-score) still exits 1 when anything is flagged
        proc = subprocess.run([sys.executable, "triage.py", base, "--no-llm"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 1)

    def test_dead_endpoint_falls_back_to_rules(self):
        rc, out, _ = run_triage(SAMPLES, use_llm=True, llm_url="http://127.0.0.1:9/v1")
        self.assertFalse(out["llm_answered"])
        self.assertEqual(out["flagged"], 3)  # same as rules-only
        self.assertEqual(rc, 1)

    def test_no_llm_flag(self):
        rc, out, _ = run_triage(SAMPLES, use_llm=False)
        self.assertIsNone(out["llm_endpoint"])
        self.assertFalse(out["llm_answered"])

    # ---- output formats / exit codes --------------------------------------
    def test_clean_folder_exits_zero(self):
        import tempfile, os
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "ok.txt"), "w") as fh:
                fh.write("[a] lunch at noon?\n[b] sure, 12:30 at the usual place\n")
            rc, out, _ = run_triage(d, use_llm=False)
            self.assertEqual(rc, 0)
            self.assertEqual(out["flagged"], 0)

    def test_jsonl_thread_grouping(self):
        rc, out, _ = run_triage("samples/malicious_romance_investment.jsonl", use_llm=False)
        self.assertEqual(len(out["results"]), 1)
        self.assertEqual(out["results"][0]["thread"], "malicious_romance_investment")
        self.assertGreaterEqual(out["results"][0]["score"], 10)


if __name__ == "__main__":
    unittest.main(verbosity=2)