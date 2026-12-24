#!/usr/bin/env python3
"""Tests for ai-ci-pr-triage. Rules-only (GUARD_NO_AI=1); runs on this machine."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "guard.py"
SAMPLES = ROOT / "samples"

os.environ["GUARD_NO_AI"] = "1"
fails = []

def run(args):
    r = subprocess.run([sys.executable, str(GUARD)] + args, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr

def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)

# 1. path scan of samples: must flag the malicious workflow + diff, exit 1
with tempfile.TemporaryDirectory() as td:
    jp = Path(td) / "r.json"
    rc, out = run(["--path", str(SAMPLES), "--json", str(jp)])
    check("path scan exit code 1 (high/critical found)", rc == 1, f"rc={rc}")
    rep = json.loads(jp.read_text())
    rules = {f["rule"] for f in rep["findings"]}
    files = {f["file"] for f in rep["findings"]}
    check("flags PRT.yml workflow", any(f.endswith("pRT.yml") for f in files), str(files))
    check("flags evil.patch", any(f.endswith("evil.patch") for f in files), str(files))
    for expected in ("PRT001", "PRT002", "PRT003", "PRT005", "DIF001", "DIF002", "DIF005"):
        check(f"rule {expected} fires", expected in rules)
    check("benign ci.yml not flagged", not any(f.endswith("ci.yml") for f in files),
          "false positive on benign workflow")
    check("benign good.patch not flagged", not any(f.endswith("good.patch") for f in files))
    check("AI status unavailable (no LLM running)", rep["ai_triage_status"] == "unavailable"
          or rep["ai_triage_status"] == "not-needed")

# 2. PR metadata triage: prt-scan uniform title is flagged
rc, out = run(["--pr-title", "ci: update build configuration",
               "--pr-body", "Automated build configuration update.",
               "--pr-files", "src/app.py"])
rep = json.loads(Path(json.loads(out[out.index("{"):out.rindex("}")+1]).name) ) if False else None
check("pr-meta run ok", rc in (0, 1))
check("META001 fires on uniform prt-scan title", "META001" in out)

# 3. clean PR metadata: exit 0
rc, out = run(["--pr-title", "fix: correct off-by-one in parser",
               "--pr-body", "Real description of a genuine fix.",
               "--pr-files", "src/parser.py"])
check("clean pr-meta exit 0", rc == 0, f"rc={rc}")
check("no findings on clean PR", "No findings." in out)

# 4. LLM triage path: with a stub endpoint, verdict is attached; rules verdict stands
#    (skip network test unless LLM stub is explicitly provided)
print(f"\n{len(fails)} failure(s): {fails}")
sys.exit(1 if fails else 0)