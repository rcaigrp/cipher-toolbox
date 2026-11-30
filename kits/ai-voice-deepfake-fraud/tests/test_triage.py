import json, subprocess, sys, pathlib
KIT = pathlib.Path(__file__).resolve().parents[1]

def run(input_name):
    p = subprocess.run([sys.executable, str(KIT/"triage.py"), "--input", str(KIT/"sample-inputs"/input_name), "--no-llm"], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)

def test_malicious_flagged():
    out = run("malicious.txt")
    assert out["final"] == "suspicious", out
    assert len(out["rule_signals"]) >= 3, out

def test_benign_not_flagged():
    out = run("benign.txt")
    assert out["final"] == "benign", out
    assert out["rule_signals"] == [], out

if __name__ == "__main__":
    test_malicious_flagged(); test_benign_not_flagged(); print("PASS")
