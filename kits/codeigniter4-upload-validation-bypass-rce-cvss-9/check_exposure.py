#!/usr/bin/env python3
import json, os, re, socket, subprocess, sys
from pathlib import Path

BASE = Path('.')
FIX = (4,7,5)

def parse_ver(s):
    m = re.match(r'\s*(\d+)\.(\d+)\.(\d+)', s or '')
    if not m: return None
    return tuple(int(p) for p in m.groups())

def findings():
    out=[]
    # composer.lock / composer.json
    for f in ['composer.lock','composer.json','vendor/codeigniter4/framework/composer.json','vendor/codeigniter4/framework/src/CodeIgniter.php']:
        p=Path(f)
        if not p.exists(): continue
        try: txt=p.read_text(errors='replace')
        except Exception: continue
        for pat in [r'"codeigniter4/framework".*?"version"\s*:\s*"([^"]+)"',
                    r'\$version\s*=\s*[\'"]([^\'"]+)',
                    r'"version"\s*:\s*"([^"]+)"']:
            m=re.search(pat,txt)
            if m:
                v=parse_ver(m.group(1))
                if v:
                    out.append(('ci4_version',f,v,'OK' if v>=FIX else 'VULNERABLE'))
                    break
    if not any(o[0]=='ci4_version' for o in out):
        out.append(('ci4_version','(not found)',None,'NOT FOUND'))
    # risky configs
    for f in ['app/Config/Paths.php','app/Config/Filters.php','.env','php.ini']:
        p=Path(f)
        if p.exists():
            t=p.read_text(errors='replace')
            if re.search(r'(upload|public|writable)',t,re.I):
                out.append(('config',f,None,'contains upload/paths reference — review is_image/ext_in usage'))
    # exposed services (localhost only)
    try:
        out2=subprocess.check_output(['ss','-tln'],text=True,stderr=subprocess.STDOUT)
        for line in out2.splitlines()[1:]:
            m=re.search(r':(\d+)\s*$',line.strip().split()[-1])
            if m and int(m.group(1)) in (80,443,8000,8080,3000):
                out.append(('service','port '+m.group(1),None,'listening — confirm it is not internet-exposed'))
    except Exception as e:
        out.append(('service','ss',None,f'could not enumerate: {e}'))
    return out

print('CodeIgniter4 upload bypass — exposure check (read-only, this machine only)')
print('-'*80)
ver_ok=None
for kind,src,v,status in findings():
    if kind=='ci4_version':
        ver_ok = (v is not None and v>=FIX) if v is not None else None
        print(f'[version] {src}: {v} -> {status}')
    else:
        print(f'[{kind}] {src}: {status}')
print('-'*80)
if ver_ok is True:
    print('VERDICT: local CodeIgniter4 installation appears patched (>= 4.7.5).')
elif ver_ok is False:
    print('VERDICT: EXPOSED / VULNERABLE — upgrade codeigniter4/framework to >= 4.7.5 and harden upload dirs now.')
else:
    print('VERDICT: CodeIgniter4 not detected in local project files — cannot confirm patch status; verify with `composer outdated` / lock file.')
