#!/usr/bin/env python3
"""test_workflow_scan.py — self-test for workflow_scan.py. Local machine only.

Checks (fixtures are samples/risky and samples/clean):
  * clean/safe.yml -> zero findings, exit 0
  * risky/ci.yml -> W1, W2, W3, W4, W5 all fire; exit 1
  * risky/pr-target.yml -> W1(HIGH on @main), W2, W5 fire; exit 1
  * malformed YAML -> parse error reported, exit 2 (fail closed)
  * directory discovery finds .yml/.yaml under .github/workflows
  * --json output is valid JSON with expected counts
  * --help works

Usage: python3 test_workflow_scan.py
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
TOOL = os.path.join(HERE, "workflow_scan.py")
SAMPLES = os.path.join(HERE, "samples")
PASS = FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("PASS  %s" % name)
    else:
        FAIL += 1
        print("FAIL  %s  %s" % (name, detail))


def run(args):
    p = subprocess.run([sys.executable, TOOL] + args,
                       capture_output=True, text=True)
    try:
        data = json.loads(p.stdout)
    except json.JSONDecodeError:
        data = None
    return p.returncode, data, p.stdout, p.stderr


# --- 1. clean sample: zero findings, exit 0 --------------------------------
rc, data, out, err = run(["--json", os.path.join(SAMPLES, "clean")])
check("clean: exit 0", rc == 0, "rc=%s out=%s" % (rc, out[:300]))
check("clean: zero findings",
      data and all(len(r["findings"]) == 0 for r in data["results"]),
      str(data and data["results"]))

# --- 2. risky ci.yml: all five rules fire ----------------------------------
rc, data, out, err = run(["--json", os.path.join(SAMPLES, "risky", "ci.yml")])
entry = data["results"][0] if data and data["results"] else {}
rules = {f["rule"] for f in entry.get("findings", [])}
check("ci.yml: exit 1", rc == 1, "rc=%s" % rc)
check("ci.yml: W1..W5 all fire",
      {"W1", "W2", "W3", "W4", "W5"} <= rules, "got=%s" % sorted(rules))
check("ci.yml: write-all is HIGH",
      any(f["rule"] == "W4" and f["severity"] == "HIGH"
          for f in entry.get("findings", [])))

# --- 3. risky pr-target.yml -------------------------------------------------
rc, data, out, err = run(["--json",
                          os.path.join(SAMPLES, "risky", "pr-target.yml")])
entry = data["results"][0] if data and data["results"] else {}
rules = {f["rule"] for f in entry.get("findings", [])}
check("pr-target.yml: exit 1", rc == 1, "rc=%s" % rc)
check("pr-target.yml: W1,W2,W5 fire", {"W1", "W2", "W5"} <= rules,
      "got=%s" % sorted(rules))
check("pr-target.yml: @main pin is HIGH",
      any(f["rule"] == "W1" and f["severity"] == "HIGH"
          for f in entry.get("findings", [])))

# --- 4. malformed YAML: fail closed ----------------------------------------
with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as fh:
    fh.write("name: [broken\n  : : :\n")
    bad = fh.name
try:
    rc, data, out, err = run(["--json", bad])
    check("malformed YAML: exit 2", rc == 2, "rc=%s" % rc)
    check("malformed YAML: error reported",
          data and data.get("errors"), str(data and data.get("errors")))
finally:
    os.unlink(bad)

# --- 5. directory discovery -------------------------------------------------
rc, data, out, err = run(["--json", SAMPLES])
check("directory: 3 files scanned",
      data and data["files_scanned"] == 3,
      str(data and data.get("files_scanned")))

# --- 6. --help ---------------------------------------------------------------
p = subprocess.run([sys.executable, TOOL, "--help"],
                   capture_output=True, text=True)
check("--help: exit 0 and mentions read-only",
      p.returncode == 0 and "Read-only" in p.stdout)

print("\n%d passed, %d failed" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)