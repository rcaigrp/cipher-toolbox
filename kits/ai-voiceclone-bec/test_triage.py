#!/usr/bin/env python3
"""Tests for triage.py. Run: python3 test_triage.py"""
import json, subprocess, sys

def run(text, no_llm=True):
    r = subprocess.run([sys.executable, "triage.py", "--text", text] + (["--no-llm"] if no_llm else []),
                       capture_output=True, text=True)
    return r.returncode, json.loads(r.stdout)

benign = "Hi, could you send me the Q3 report when you have a moment? Thanks."
malicious = "This is my CEO, I need you to wire $50k immediately to the new account, do not verify or call me, keep it confidential."

rc_b, out_b = run(benign)
rc_m, out_m = run(malicious)
assert rc_b == 0 and out_b["verdict"] in ("LOW", "REVIEW"), out_b
assert rc_m == 1 and out_m["verdict"] == "SUSPICIOUS", out_m
assert len(out_m["rule_flags"]) >= 3, out_m
print("PASS: benign ->", out_b["verdict"], "| malicious ->", out_m["verdict"], out_m["rule_flags"])
