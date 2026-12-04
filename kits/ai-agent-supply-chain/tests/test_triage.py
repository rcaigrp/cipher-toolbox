import json, subprocess, sys
from pathlib import Path
KIT = Path(__file__).resolve().parents[1]

def run(sample):
    r = subprocess.run([sys.executable, str(KIT/"triage.py"), str(KIT/"samples"/sample), "--no-llm"], capture_output=True, text=True)
    return json.loads(r.stdout)

def test_benign_has_few_hits():
    out = run("benign.txt")
    assert out["rule_hits"] == [] or len(out["rule_hits"]) <= 1

def test_suspicious_flags_network_and_creds():
    out = run("suspicious.txt")
    rules = {h["rule"] for h in out["rule_hits"]}
    assert "hardcoded-endpoint" in rules
    assert "credential-harvest" in rules or "env-exfil" in rules

if __name__ == "__main__":
    test_benign_has_few_hits(); test_suspicious_flags_network_and_creds()
    print("OK")
