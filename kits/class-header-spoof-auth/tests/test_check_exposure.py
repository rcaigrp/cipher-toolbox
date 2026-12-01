import json, subprocess, sys, tempfile, os
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / 'scripts' / 'check_exposure.py'

def run(*args):
    return subprocess.run([sys.executable, str(SCRIPT), *args], capture_output=True, text=True)

def test_help():
    r = run('--help'); assert r.returncode == 0 and 'usage' in r.stdout.lower()

def test_scan_dir_finds_hit():
    with tempfile.TemporaryDirectory() as d:
        p = Path(d)/'proxy.conf'
        p.write_text('location / { proxy_set_header X-Forwarded-Uri $uri; skip-auth true; }\n')
        r = run('--scan-dir', d)
        assert r.returncode == 0
        data = json.loads(r.stdout)
        assert any(f.get('file') == str(p) for f in data['findings'])

def test_clean_dir_has_no_config_hit():
    with tempfile.TemporaryDirectory() as d:
        Path(d,'ok.conf').write_text('server { listen 80; }\n')
        r = run('--scan-dir', d)
        assert r.returncode == 0
        data = json.loads(r.stdout)
        assert not any(f['type'] == 'config_hit' for f in data['findings'])

def test_output_is_json_with_count():
    r = run()
    assert r.returncode == 0
    data = json.loads(r.stdout)
    assert data['count'] == len(data['findings'])
