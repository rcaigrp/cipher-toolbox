import json, subprocess, sys
from pathlib import Path
KIT = Path(__file__).resolve().parent.parent

def run(target):
    return subprocess.run([sys.executable, str(KIT/"scan_model_artifact.py"), str(target), "--format", "json"], capture_output=True, text=True)

def test_bad_flags_critical():
    r = run(KIT/"samples/bad")
    out = json.loads(r.stdout)
    rules = {f["rule"] for f in out["findings"]}
    assert "remote-code" in rules and "unsafe-serialization" in rules
    assert r.returncode == 2

def test_good_clean():
    r = run(KIT/"samples/good")
    out = json.loads(r.stdout)
    assert r.returncode == 0, out
    assert out["findings"] == []

if __name__ == "__main__":
    test_bad_flags_critical(); test_good_clean(); print("OK")
