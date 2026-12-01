import subprocess, tempfile, os
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent

def test_check_exposure_runs():
    r = subprocess.run(["python3","check_exposure.py"],cwd=ROOT,capture_output=True,text=True)
    assert r.returncode == 0
    assert "VERDICT" in r.stdout

def test_yara_flags_sample():
    with tempfile.NamedTemporaryFile("w",suffix=".txt",delete=False) as f:
        f.write("path=/agents\nAUTH_ENFORCE=true\n")
        p = f.name
    try:
        r = subprocess.run(["yara","rules/praisonai_auth_bypass.yar",p],cwd=ROOT,capture_output=True,text=True)
        assert r.returncode == 0 and "PraisonAI_AuthBypass_Indicators" in r.stdout
    finally: os.unlink(p)

def test_hunt_grep_sample():
    with tempfile.NamedTemporaryFile("w",suffix=".log",delete=False) as f:
        f.write('"GET /agents HTTP/1.1" 200\n"GET /api/agents HTTP/1.1" 200\n')
        p = f.name
    try:
        import re
        lines = open(p).read().splitlines()
        hits = [l for l in lines if re.search(r'"(GET|POST) [^"]*/(agents|teams|sessions|run)([? ]|$)', l, re.I) and "/api/" not in l]
        assert len(hits) == 1
    finally: os.unlink(p)
