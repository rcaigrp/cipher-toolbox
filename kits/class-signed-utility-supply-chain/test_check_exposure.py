import os, subprocess, sys
def run(*args): return subprocess.run([sys.executable, 'check_exposure.py', *args], capture_output=True, text=True)
def test_help(): r=run('--help'); assert r.returncode==0 and 'Usage' in r.stdout
def test_scan(): r=run(); assert r.returncode==0 and 'total findings:' in r.stdout
def test_readme_files():
    for f in ['README.md','FORESIGHT.md','check_exposure.py','detection_rules/scheduled_task_by_utility.yml','detection_rules/signed_utility_python.yml']:
        assert os.path.isfile(f), f
if __name__ == '__main__':
    test_help(); test_scan(); test_readme_files(); print('OK')
