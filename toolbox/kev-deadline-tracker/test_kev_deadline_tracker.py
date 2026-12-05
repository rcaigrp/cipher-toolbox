import json, subprocess, sys
from pathlib import Path

HERE = Path(__file__).parent

def run(*args):
    return subprocess.run([sys.executable, str(HERE/'kev_deadline_tracker.py'), *args],
                          capture_output=True, text=True)

def test_json_buckets():
    r = run('--kev', str(HERE/'test_kev.json'), '--date', '2026-12-04', '--json')
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    counts = d['counts']
    assert counts['overdue'] == 1
    assert counts['due_today'] == 1
    assert counts['due_soon'] == 1
    assert counts['upcoming'] == 1
    assert counts['no_due_date'] == 1
    assert counts['bad_due_date'] == 1
    cvd = {i['cveID'] for i in d['items']}
    assert cvd == {f'CVE-2026-{n:04d}' for n in range(1,7)}

def test_category_filter():
    r = run('--kev', str(HERE/'test_kev.json'), '--date', '2026-12-04',
            '--category', 'overdue', '--json')
    d = json.loads(r.stdout)
    assert len(d['items']) == 1 and d['items'][0]['cveID'] == 'CVE-2026-0001'

def test_bad_kev_path():
    r = run('--kev', '/nonexistent.json')
    assert r.returncode == 2

if __name__ == '__main__':
    test_json_buckets(); test_category_filter(); test_bad_kev_path()
    print('all tests passed')
