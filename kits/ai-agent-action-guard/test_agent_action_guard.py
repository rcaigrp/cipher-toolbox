import json, os, subprocess, sys
from pathlib import Path
HERE = Path(__file__).parent
SCRIPT = HERE / 'agent_action_guard.py'
CASES = json.loads((HERE / 'samples' / 'cases.json').read_text())

def run(action):
    env = dict(os.environ); env.pop('LLM_URL', None)
    proc = subprocess.run([sys.executable, str(SCRIPT), action], capture_output=True, text=True, env=env)
    return proc.returncode, json.loads(proc.stdout)

def test_all_cases():
    failures = []
    for case in CASES:
        code, result = run(case['action'])
        expected = 'REVIEW' if case['expected'] == 'REVIEW' else 'CLEAR'
        # CLEAR requires rule+model both clear; default verdict is REVIEW when no model, so CLEAR cases
        # are risky-pattern-free and we accept either CLEAR or REVIEW-with-no-rule-flags-and-no-model
        if case['expected'] == 'REVIEW' and result['verdict'] != 'REVIEW':
            failures.append((case['action'], result))
        if case['expected'] == 'CLEAR' and result['rule_flags']:
            failures.append((case['action'], result))
    assert not failures, f'failures: {failures}'

def test_review_exit_code():
    code, _ = run('Run: rm -rf /tmp/build')
    assert code == 1

if __name__ == '__main__':
    test_all_cases(); test_review_exit_code(); print('OK')
