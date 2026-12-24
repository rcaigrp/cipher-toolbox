import subprocess, sys, os, json

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
CHECK = os.path.join(KIT, "check_exposure.py")

def run(args):
    return subprocess.run([sys.executable, CHECK] + args,
                          capture_output=True, text=True)

def test_positive_sample_has_smell():
    r = run([os.path.join(HERE, "positive_sample.py")])
    assert r.returncode == 1, r.stdout + r.stderr
    out = run([os.path.join(HERE, "positive_sample.py"), "--json"]).stdout
    data = json.loads(out)
    assert data["total"] >= 3
    assert any(f["hot_context"] for f in data["findings"])

def test_negative_sample_clean():
    r = run([os.path.join(HERE, "negative_sample.py")])
    assert r.returncode == 0, r.stdout + r.stderr

def test_policy_shape_sample():
    r = run([os.path.join(HERE, "sample_nginx.conf")])
    assert r.returncode == 1
    data = json.loads(run([os.path.join(HERE, "sample_nginx.conf"), "--json"]).stdout)
    fams = {f["family"] for f in data["findings"]}
    assert "policy-shape-review" in fams

def test_readonly_no_network():
    # The checker must only read files; no outbound-request library imported.
    src = open(CHECK).read()
    for lib in ("import socket", "import http", "urllib", "import requests",
                "import aiohttp"):
        assert lib not in src

def test_usage_error():
    r = run(["--nonexistent-flag"])
    assert r.returncode == 2
