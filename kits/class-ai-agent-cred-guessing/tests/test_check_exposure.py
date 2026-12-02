import importlib.util, sys, tempfile, os
spec = importlib.util.spec_from_file_location('chk','check_exposure.py')
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

def run(txt):
    with tempfile.NamedTemporaryFile('w',suffix='.conf',delete=False) as f:
        f.write(txt); path=f.name
    mod.issues=[]
    mod.check(path)
    res=list(mod.issues); os.unlink(path)
    return res

# weak config flags password auth
r = run('PasswordAuthentication yes\nPermitRootLogin yes\nPort 2222\n')
sev = {s for s,_ in r}
assert ('high','PasswordAuthentication enabled (or default yes)') in r
assert ('medium','PermitRootLogin enabled') in r
assert any('2222' in m for _,m in r)

# hardened config
r = run('PasswordAuthentication no\nPermitRootLogin no\nPubkeyAuthentication yes\nPort 22\n')
assert not any(s=='high' for s,_ in r)
assert not any('PermitRootLogin' in m for _,m in r)

# missing file
r = run('')  # empty -> treated as defaults
assert any('PasswordAuthentication' in m for _,m in r)
print('all tests passed')
