#!/usr/bin/env python3
"""Regression tests for the fixes Patch applied to guard.py.
Runs rules-only (GUARD_NO_AI=1) so it needs no LLM endpoint."""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GUARD = ROOT / "guard.py"

os.environ["GUARD_NO_AI"] = "1"
fails = []


def run(args):
    r = subprocess.run([sys.executable, str(GUARD)] + args, capture_output=True, text=True)
    return r.returncode, r.stdout + r.stderr


def check(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  {detail}" if detail and not cond else ""))
    if not cond:
        fails.append(name)


# 1. No-findings scan must exit 0 with no traceback (was: KeyError: 'none').
with tempfile.TemporaryDirectory() as td:
    rc, out = run(["--path", td])
    check("empty dir exits 0 (no KeyError)", rc == 0, f"rc={rc}")
    check("empty dir prints No findings", "No findings" in out)
    check("empty dir has no traceback", "Traceback" not in out, out[-200:])

# 2. --path may point at a single file (was: scanned nothing, reported "No findings").
rc, out = run(["--path", str(ROOT / "samples/diffs/evil.patch")])
check("--path single file exits 1", rc == 1, f"rc={rc}")
check("--path single file reports the diff", "evil.patch" in out)
rc, out = run(["--path", str(ROOT / "samples/diffs/good.patch")])
check("--path single benign file exits 0", rc == 0, f"rc={rc}")

# 3. --pr-files without --pr-title must scan, not error and not crash on None title.
rc, out = run(["--pr-files", "tests/conftest.py", "src/app.py"])
check("--pr-files alone exits 0 on clean paths", rc == 0, f"rc={rc}\n{out}")
check("--pr-files alone has no traceback", "Traceback" not in out, out[-200:])
rc, out = run(["--pr-files", "ci/setup.sh"])
check("--pr-files alone flags exec-looking file", "META002" in out or "setup.sh" in out, out[-300:])

# 4. Unwritable --json/--md must warn, not traceback, and keep the real exit code.
with tempfile.TemporaryDirectory() as td:
    bad = Path(td) / "does-not-exist" / "r.json"
    rc, out = run(["--pr-title", "Add pytest config", "--json", str(bad)])
    check("bad --json path warns", "warning:" in out, out[-200:])
    check("bad --json path has no traceback", "Traceback" not in out)
    check("bad --json path keeps exit code", rc == 0, f"rc={rc}")

# 5. ^-anchored per-line rules must match added lines that are not the first line.
sys.path.insert(0, str(ROOT))
import guard  # noqa: E402

text = "diff --git a/x b/x\n@@\n+  eval(payload)\n+exec(decode())\n"
rules = {f["rule"] for f in guard.scan_text("x.patch", text)}
check("DIF008 fires on a later added line", "DIF008" in rules, str(rules))
check("DIF008 fires on eval( without space",
      any(f["rule"] == "DIF008" for f in guard.scan_text("x.patch", "a\nb\n+  eval(z)\n")))

# 6. base64 --decode (GNU long form) is matched (DIF009).
check("DIF009 matches --decode",
      any(f["rule"] == "DIF009" for f in guard.scan_text("x.yml", "run: echo aGk= | base64 --decode\n")))
check("DIF009 matches -D",
      any(f["rule"] == "DIF009" for f in guard.scan_text("x.yml", "run: base64 -D <<< $BLOB\n")))

# 7. DIF010 catches a decoded-and-executed blob, and does not fire on innocents.
check("DIF010 fires on b64decode+exec",
      any(f["rule"] == "DIF010"
          for f in guard.scan_text("x.py", 'a\n+exec(__import__("base64").b64decode("e").decode())\n')))
check("DIF010 fires on atob+eval",
      any(f["rule"] == "DIF010" for f in guard.scan_text("x.js", 'a\n+eval(atob("cGFn"))\n')))
check("DIF010 silent on plain print",
      not any(f["rule"] == "DIF010" for f in guard.scan_text("x.py", 'a\n+print("b64decode")\n')))

# 8. End-to-end: the real samples still behave, benign stays clean.
with tempfile.TemporaryDirectory() as td:
    jp = Path(td) / "r.json"
    rc, out = run(["--path", str(ROOT / "samples"), "--json", str(jp)])
    check("sample scan still exits 1", rc == 1, f"rc={rc}")
    rep = json.loads(jp.read_text())
    files = {f["file"] for f in rep["findings"]}
    check("benign ci.yml still clean", not any(f.endswith("ci.yml") for f in files), str(files))
    check("benign good.patch still clean", not any(f.endswith("good.patch") for f in files), str(files))

print(f"\n{len(fails)} failure(s): {fails}")
sys.exit(1 if fails else 0)