#!/usr/bin/env python3
"""Read-only exposure check for PraisonAI/aiui auth bypass (CVE-2026-140348)."""
import re, subprocess, sys
from pathlib import Path

FIXED = "0.3.155"
def ver_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) if re.findall(r"\d+", v) else (0,0,0)

findings = []
# 1. installed versions
for pkg in ("aiui", "praisonai"):
    try:
        out = subprocess.check_output(["python3","-m","pip","show",pkg], stderr=subprocess.STDOUT).decode()
        m = re.search(r"^Version:\s*(.+)$", out, re.M)
        if m:
            v = m.group(1).strip()
            findings.append((pkg, v, "OK" if ver_tuple(v) >= ver_tuple(FIXED) else "VULNERABLE (<0.3.155)"))
        else:
            findings.append((pkg, "?", "version unreadable"))
    except Exception:
        try:
            out = subprocess.check_output(["python3","-c",f"import {pkg}; print({pkg}.__version__)"], stderr=subprocess.STDOUT).decode().strip()
            findings.append((pkg, out, "OK" if ver_tuple(out) >= ver_tuple(FIXED) else "VULNERABLE (<0.3.155)"))
        except Exception:
            findings.append((pkg, "not installed", "skipped"))
# 2. AUTH_ENFORCE config in current dir
env_hits = []
for f in Path(".").rglob("*"):
    try:
        if f.is_file() and f.stat().st_size < 200_000 and f.suffix in (".env",".toml",".yaml",".yml",".json",".ini",".conf",".sh",".py",".txt",""):
            txt = f.read_text(errors="ignore")
            if "AUTH_ENFORCE" in txt:
                env_hits.append(str(f))
    except Exception:
        pass
# 3. local listening ports (pragmatic: high ports typical of dev servers)
listeners = []
try:
    out = subprocess.check_output(["ss","-tlnp"], stderr=subprocess.STDOUT).decode()
    for line in out.splitlines()[1:]:
        m = re.search(r":(\d+)\s", line)
        if m and int(m.group(1)) > 1024:
            listeners.append(line.strip())
except Exception:
    pass

print("=== PraisonAI auth-bypass exposure check (this machine) ===")
for pkg, v, status in findings:
    print(f"[{status:>24}] {pkg}: {v}")
print(f"\nAUTH_ENFORCE mentioned in local files: {env_hits or 'none'}")
print("Local high-port listeners:")
for l in listeners[:20]: print("  ", l)
vuln = any(s.startswith("VULNERABLE") for _,_,s in findings)
verdict = "NOT EXPOSED (no vulnerable install found)" if not vuln else "EXPOSED — upgrade or gate unprefixed routes now"
print(f"\nVERDICT: {verdict}")
sys.exit(0 if not vuln else 1)
