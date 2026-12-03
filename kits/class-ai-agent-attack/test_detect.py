import subprocess, tempfile, os, sys

def run(root):
    return subprocess.check_output([sys.executable, 'detect.py', '--root', root], text=True)

t = tempfile.mkdtemp()
with open(os.path.join(t, 'leak.py'), 'w') as f:
    f.write('key = "AKIA' + 'A'*16 + '"\n')
out = run(t)
assert 'possible secret material' in out, out
os.makedirs(os.path.join(t, 'repo', '.git'))
with open(os.path.join(t, 'repo', 'code.py'), 'w') as f:
    f.write('print("ok")\n')
out = run(t)
assert 'git repo with history present' in out, out
print('tests pass')
