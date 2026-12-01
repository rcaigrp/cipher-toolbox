import json, pathlib, subprocess, sys
TOOL = pathlib.Path(__file__).resolve().parents[1] / "harden_check.py"

def test_runs_and_emits_json():
    p = subprocess.run([sys.executable, str(TOOL)], capture_output=True, text=True)
    assert p.returncode in (0, 1), p.stderr
    out = json.loads(p.stdout)
    assert out["summary"]["total"] == len(out["checks"])
    assert out["summary"]["total"] >= 5
    for c in out["checks"]:
        assert c["status"] in ("pass", "fail", "warn", "unknown")
        assert {"id", "category", "status", "detail"} <= set(c)

def test_no_json_flag():
    p = subprocess.run([sys.executable, str(TOOL), "--no-json"], capture_output=True, text=True)
    assert p.returncode in (0, 1)
    assert "pass" in p.stdout.lower()

if __name__ == "__main__":
    test_runs_and_emits_json(); test_no_json_flag(); print("PASS")
