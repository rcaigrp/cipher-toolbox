#!/usr/bin/env python3
"""Tests for ci-config-audit — runs the tool as a subprocess against the
fixtures in ../samples and asserts expected rules fire (and don't fire on
the good fixtures). Read-only; no network, no execution of scanned content."""

import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOL = HERE.parent / "ci_config_audit.py"
BAD = HERE.parent / "samples" / "bad"
GOOD = HERE.parent / "samples" / "good"

PASS, FAIL = 0, []


def check(name, cond):
    global PASS
    if cond:
        PASS += 1
        print("PASS %s" % name)
    else:
        FAIL.append(name)
        print("FAIL %s" % name)


def run(args):
    return subprocess.run([sys.executable, str(TOOL)] + args,
                          capture_output=True, text=True)


def rules_in(result):
    """Rule ids from finding lines: '[CRITICAL] PRT001  path - message'."""
    return set(re.findall(r"^\[[A-Z]+\]\s+([A-Z]+\d+)\b",
                          result.stdout + result.stderr, re.MULTILINE))


def findings_json(path):
    return json.loads(Path(path).read_text())


# ---------------------------------------------------------------- happy path
r = run(["--path", str(BAD)])
check("bad samples exit 1 (findings)", r.returncode == 1)
rs = rules_in(r)
check("PRT001 fires (pull_request_target + PR-head checkout)", "PRT001" in rs)
check("PRT003 fires (secrets in pull_request_target job)", "PRT003" in rs)
check("ACT001 fires (mutable ref @main)", "ACT001" in rs)
check("ACT002 fires (floating major tag @v4)", "ACT002" in rs)
check("ACT003 fires (SHA-pinned action, info)", "ACT003" in rs)
check("RUN001 fires (self-hosted under pull_request*)", "RUN001" in rs)
check("SHL001 fires (untrusted event input in run:)", "SHL001" in rs)
check("WFR001 fires (workflow_run + secrets)", "WFR001" in rs)
check("BASH01 fires (unbounded history file)", "BASH01" in rs)
check("PERM001 fires (no permissions: block)", "PERM001" in rs)
check("GL003 fires (secret-looking job variable)", "GL003" in rs)
check("JK001 fires (credentials in sh step)", "JK001" in rs)
check("JK002 fires (checkout from $GIT_* var)", "JK002" in rs)

r = run(["--path", str(GOOD)])
check("good samples exit 0", r.returncode == 0)
check("good samples: no PRT rules", not ({"PRT001", "PRT003"} & rules_in(r)))
check("good samples: no JK rules", not ({"JK001", "JK002"} & rules_in(r)))
check("good samples: only ACT003 info", rules_in(r) <= {"ACT003"})

# ------------------------------------------------------------- single files
r = run(["--path", str(BAD / "Jenkinsfile")])
check("single Jenkinsfile scans (JK001+JK002)",
      r.returncode == 1 and {"JK001", "JK002"} <= rules_in(r))

r = run(["--path", str(BAD / ".gitlab-ci.yml")])
check("single .gitlab-ci.yml scans (GL003)",
      r.returncode == 1 and "GL003" in rules_in(r))

r = run(["--path", str(GOOD / ".github" / "workflows" / "ci.yml")])
check("single good workflow exits 0", r.returncode == 0)

# ------------------------------------------------------------------ options
with tempfile.TemporaryDirectory() as tmp:
    report = Path(tmp) / "r.json"
    r = run(["--path", str(BAD), "--json", str(report)])
    check("--json report written", r.returncode == 1 and report.exists())
    d = findings_json(report)
    fs = d["findings"] if isinstance(d, dict) else d
    check("--json has findings list", isinstance(fs, list) and len(fs) >= 10)
    check("--json findings have rule/severity/location keys",
          all({"rule", "severity", "location"} <= set(f) for f in fs))

r = run(["--path", str(GOOD), "--fail-on", "high"])
check("good: --fail-on high exits 0", r.returncode == 0)

r = run(["--path", str(BAD), "--fail-on", "critical"])
check("bad: --fail-on critical still exits 1 (PRT001 is critical)",
      r.returncode == 1)

# --strict means "any finding at all fails" — the good tree emits ACT003
# (info) by design, so it must still exit 1 under --strict.
r = run(["--path", str(GOOD), "--strict"])
check("good: --strict exits 1 (info ACT003 counts under --strict)",
      r.returncode == 1)

r = run(["--path", str(BAD), "--repo-owner", "some-vendor"])
check("--repo-owner exempts first-party actions",
      "ACT001" not in rules_in(r) and "ACT002" in rules_in(r))

r = run(["--path", "/nonexistent/path"])
check("missing path exits 2", r.returncode == 2)

r = run(["--help"])
check("--help works", r.returncode == 0 and "usage" in r.stdout)

# ---------------------------------------------------------------- summary
print("\n%d checks, %d failure(s)%s"
      % (PASS + len(FAIL), len(FAIL),
         ("\n  " + "\n  ".join(FAIL)) if FAIL else ""))
sys.exit(1 if FAIL else 0)
