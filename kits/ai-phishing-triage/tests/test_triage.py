import json, subprocess, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from triage import triage

MAL = "URGENT: Your account is locked. Verify your password within 24 hours at http://secure-billing-portal.biz/verify or your account will be suspended. Click here immediately."
BEN = "Hi team, the sprint retro is moved to 3pm today. Please bring your notes."

def test_malicious():
    r = triage(MAL)
    assert r["verdict"] in ("phishing", "suspicious"), r
    assert r["rule_score"] >= 5, r

def test_benign():
    r = triage(BEN)
    assert r["verdict"] == "benign", r

def test_cli():
    p = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "..", "triage.py"), "-"], input=MAL, capture_output=True, text=True)
    assert p.returncode == 0 and "verdict" in p.stdout

if __name__ == "__main__":
    test_malicious(); test_benign(); test_cli(); print("ALL TESTS PASSED")
