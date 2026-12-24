#!/usr/bin/env python3
"""Self-test for ai-fake-candidate-guard. Runs offline (rules + LLM fallback)."""
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import guard

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")

BENIGN = {"name": "A (test)", "video_interview": "yes", "camera_off": "no",
          "profile_photo": "matches", "audio_quality": "normal",
          "take_home": "own_account", "refs_verified": "yes",
          "background_check": "yes", "email_domain": "company_like",
          "location": "consistent", "request": "normal_start"}
BAD = {"name": "B (test)", "video_interview": "audio_only", "camera_off": "yes",
       "profile_photo": "reverse_image_hit", "audio_quality": "studio_clean",
       "take_home": "fresh_account", "refs_verified": "unreachable",
       "background_check": "waived", "email_domain": "disposable",
       "location": "conflicting", "request": "prod_access"}


class Rules(unittest.TestCase):
    def test_benign_scores_low(self):
        r = guard.score_candidate(BENIGN)
        self.assertEqual(r["level"], "INFO")
        self.assertEqual(r["findings"], [])

    def test_bad_scores_high(self):
        r = guard.score_candidate(BAD)
        self.assertEqual(r["level"], "HIGH")
        ids = {f["id"] for f in r["findings"]}
        for expected in ("video_missing", "camera_off", "take_home_account_mismatch",
                         "references_unverified", "early_privilege_request"):
            self.assertIn(expected, ids)

    def test_verification_tasks_generated(self):
        tasks = guard.triage([BAD], use_llm=False)[0]["verification_tasks"]
        self.assertTrue(tasks)
        self.assertTrue(any("least-privilege" in t for t in tasks))

    def test_unknown_values_do_not_crash(self):
        r = guard.score_candidate({"name": "X", "video_interview": "maybe",
                                   "request": "asked about benefits"})
        self.assertEqual(r["level"], "INFO")

    def test_llm_unavailable_falls_back(self):
        os.environ["LLM_URL"] = "http://127.0.0.1:9/v1"
        os.environ["LLM_TIMEOUT"] = "1"
        try:
            results = guard.triage([BAD], use_llm=True)
        finally:
            os.environ.pop("LLM_URL", None)
            os.environ.pop("LLM_TIMEOUT", None)
        self.assertEqual(results[0]["llm"]["status"], "unavailable")
        self.assertEqual(results[0]["level"], "HIGH")  # rules still drive the score


class Parsing(unittest.TestCase):
    def test_json_and_blocks_agree(self):
        js = guard.load_candidates(os.path.join(SAMPLES, "candidates.json"))
        blocks = guard.load_candidates(os.path.join(SAMPLES, "candidates.md"))
        self.assertEqual(len(js), 3)
        self.assertEqual(len(blocks), 3)
        self.assertEqual([r["level"] for r in guard.triage(blocks, use_llm=False)],
                         ["INFO", "HIGH", "HIGH"])


class Cli(unittest.TestCase):
    def test_exit_code_and_files(self):
        with tempfile.TemporaryDirectory() as d:
            jpath = os.path.join(d, "out.json")
            mpath = os.path.join(d, "report.md")
            rc = guard.main([os.path.join(SAMPLES, "candidates.json"), "--no-llm",
                             "--json", jpath, "--format", "md", "-o", mpath])
            self.assertEqual(rc, 1)  # a HIGH candidate is present
            self.assertTrue(os.path.getsize(jpath) > 0)
            self.assertIn("HIGH", open(mpath).read())

    def test_clean_input_returns_zero(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "one.json")
            with open(p, "w") as fh:
                json.dump([BENIGN], fh)
            self.assertEqual(guard.main([p, "--no-llm"]), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
