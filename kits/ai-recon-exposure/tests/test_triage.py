import json, subprocess, sys, pathlib
KIT = pathlib.Path(__file__).resolve().parent.parent
def run(sample):
    return subprocess.run([sys.executable, str(KIT/"triage.py"), "--rules-only","--file",str(KIT/"sample"/sample)],capture_output=True,text=True)
def test_benign_passes():
    r = run("benign.json"); assert r.returncode == 0, r.stdout+r.stderr
def test_risky_flags():
    r = run("risky.json"); assert r.returncode == 1, r.stdout+r.stderr
    d = json.loads(r.stdout)
    assert d["max_asset_score"] >= 60
def test_assets_scored():
    r = run("risky.json"); d = json.loads(r.stdout)
    assert len(d["assets"]) == 2
    assert any(x["name"]=="public-api" and x["severity"]=="high" for x in d["assets"])
