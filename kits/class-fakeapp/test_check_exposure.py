import subprocess, sys
def run(*args):
    return subprocess.run([sys.executable, 'scripts/check_exposure.py', *args], capture_output=True, text=True)
def test_help():
    r = run('--help'); assert r.returncode == 0 and 'Usage' in r.stdout
def test_suspicious():
    r = run('google-play-downloads.xyz'); assert r.returncode == 0 and 'SUSPICIOUS' in r.stdout
def test_legit():
    r = run('play.google.com'); assert 'ok' in r.stdout
def test_no_args_exits_2():
    r = run(); assert r.returncode == 2
