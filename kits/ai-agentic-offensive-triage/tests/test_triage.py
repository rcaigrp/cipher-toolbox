import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from triage import triage, load_events, rule_signals

def test_benign_is_not_high():
    r = triage(os.path.join(os.path.dirname(__file__), "..", "samples", "benign.jsonl"), llm_url="http://127.0.0.1:1/v1")
    assert r["risk"] in ("low","medium"), r

def test_suspicious_is_high_or_medium():
    r = triage(os.path.join(os.path.dirname(__file__), "..", "samples", "suspicious.jsonl"), llm_url="http://127.0.0.1:1/v1")
    assert r["risk"] in ("high","medium"), r
    assert r["score"] >= 30, r

def test_missing_file_or_empty():
    try:
        triage("/nonexistent/whatever.jsonl")
    except Exception:
        return
    assert False, "expected error"
