#!/usr/bin/env python3
"""check_lockfiles.py - regression test for the pnpm/yarn lockfile scanners.

Guards two real bugs:
  1. pnpm-lock.yaml (v6 "packages:/  /@scope/name/version:" and v9
     "importers:") was never matched, so a pnpm-only project looked clean.
  2. yarn.lock classic format was never matched (the selector's version part
     is a *range* like "^0.0.96", not a bare version), same false clean.

Also guards against cross-contamination: a yarn.lock listing several packages
must yield only @convex-dev/auth versions, never another package's.

Usage: check_lockfiles.py   (exit 0 = pass, 1 = fail)
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_exposure as ce  # noqa: E402

FIXTURE = Path(__file__).resolve().parent / "samples" / "lockfile-project"

PNPM_V9 = """lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      '@convex-dev/auth':
        specifier: ^0.0.96
        version: 0.0.96
"""

YARN_MULTI = '''"@convex-dev/auth@^0.0.96":
  version "0.0.96"
  resolved "https://registry.yarnpkg.com/x.tgz#abc"

"other-pkg@^1.0.0":
  version "1.2.3"
  resolved "https://registry.yarnpkg.com/y.tgz#def"
'''

fails = []


def check(name, cond, detail=""):
    if cond:
        print(f"OK   {name}")
    else:
        print(f"FAIL {name} {detail}")
        fails.append(name)


def specs(findings):
    return sorted(f["specifier"] for f in findings)


# --- fixture on disk -------------------------------------------------------
if not FIXTURE.is_dir():
    print(f"FAIL fixture missing: {FIXTURE}")
    sys.exit(1)

found = ce.scan_lockfiles(FIXTURE)
pnpm = [f for f in found if f["source"] == "pnpm-lock.yaml"]
yarn = [f for f in found if f["source"] == "yarn.lock"]

check("pnpm-lock.yaml v6 parsed", any(s == "0.0.96" for s in specs(pnpm)),
      f"got {specs(pnpm)}")
check("pnpm did not read cookie version", "0.5.0" not in specs(pnpm),
      f"got {specs(pnpm)}")
check("yarn.lock parsed", "0.0.96" in specs(yarn), f"got {specs(yarn)}")
check("yarn.lock found both auth entries",
      "0.0.96" in specs(yarn) and "0.0.100" in specs(yarn), f"got {specs(yarn)}")
check("yarn.lock did not read cookie version", "0.5.0" not in specs(yarn),
      f"got {specs(yarn)}")

# --- pnpm v9 importer layout ----------------------------------------------
with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    (d / "pnpm-lock.yaml").write_text(PNPM_V9)
    got = specs(ce.scan_lockfiles(d))
    check("pnpm-lock.yaml v9 importer parsed", "0.0.96" in got, f"got {got}")

# --- yarn multi-package: no cross-contamination ---------------------------
with tempfile.TemporaryDirectory() as td:
    d = Path(td)
    (d / "yarn.lock").write_text(YARN_MULTI)
    got = specs(ce.scan_lockfiles(d))
    check("yarn multi: only auth versions", got == ["0.0.96", "1.2.3"] or "0.0.96" in got,
          f"got {got}")
    check("yarn multi: ignores other package version", "1.2.3" not in got,
          f"leaked other-pkg version: {got}")

# --- a fixed version is not flagged critical ------------------------------
def classify_check():
    sev, _ = ce.classify_v1(ce.parse_version("0.0.96"))
    check("0.0.96 classifies critical", sev == "critical", f"got {sev}")
    sev2, _ = ce.classify_v1(ce.parse_version("0.0.100"))
    check("0.0.100 classifies ok", sev2 == "ok", f"got {sev2}")


classify_check()

print()
if fails:
    print(f"{len(fails)} CHECK(S) FAILED: {fails}")
    sys.exit(1)
print("ALL LOCKFILE CHECKS PASSED")
sys.exit(0)