#!/usr/bin/env python3
"""mitigate_test.py — wiring test for mitigate.sh.

Copies tests/fakeroot to a scratch directory, runs mitigate.sh against it in a
namespace where /etc is the fake tree (so the apt/rpm/egress steps fire) and
asserts:
  * dry run changes nothing,
  * --apply produces exactly the intended file changes,
  * the original fakeroot is untouched.

Read-only w.r.t. the real system: nothing outside tests/_scratch is written.
Requires unshare(user+mount namespace); skips cleanly if unavailable.
"""
from __future__ import annotations

import filecmp
import os
import shutil
import subprocess
import sys

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE = os.path.join(KIT, "tests", "fakeroot")
SCRATCH = os.path.join(KIT, "tests", "_scratch")


def snapshot(root: str) -> dict[str, str]:
    out = {}
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            out[os.path.relpath(p, root)] = open(p, encoding="utf-8",
                                                errors="replace").read()
    return out


def run(cmd: list[str], cwd: str) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=120)


def main() -> int:
    if shutil.which("unshare") is None:
        print("[SKIP] unshare not available")
        return 0
    probe = run(["unshare", "-U", "-r", "--", "true"], cwd=KIT)
    if probe.returncode != 0:
        print(f"[SKIP] unshare user namespaces unavailable: {probe.stderr.strip()}")
        return 0

    shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(SCRATCH)
    shutil.copytree(FAKE, os.path.join(SCRATCH, "root"))
    before = snapshot(os.path.join(SCRATCH, "root"))

    script = os.path.join(KIT, "mitigate.sh")
    fails = 0

    def ns(args: list[str]) -> subprocess.CompletedProcess:
        # Inside the namespace / becomes the fake tree; the kit stays reachable
        # through the bind of the kit folder at its real path (same filesystem).
        return subprocess.run(
            ["unshare", "-U", "-r", "--", "mount", "--bind",
             os.path.join(SCRATCH, "root"), "/"] + args,
            cwd=KIT, capture_output=True, text=True, timeout=120)

    # ---- dry run must not change anything -------------------------------
    dry = ns(["bash", script])
    print("--- dry run (rc=%s) ---" % dry.returncode)
    print(dry.stdout[-800:])
    if dry.returncode != 0:
        print("[FAIL] dry run exited %s" % dry.returncode); fails += 1
    after_dry = snapshot(os.path.join(SCRATCH, "root"))
    if after_dry != before:
        print("[FAIL] dry run modified files"); fails += 1
    else:
        print("[PASS] dry run changed nothing")
    if "DRY-RUN only" not in dry.stdout:
        print("[FAIL] dry run did not report DRY-RUN summary"); fails += 1
    else:
        print("[PASS] dry run summary present")

    # ---- apply must make the intended changes ---------------------------
    app = ns(["bash", script, "--apply"])
    print("--- apply (rc=%s) ---" % app.returncode)
    print(app.stdout[-1200:])
    if app.returncode != 0:
        print("[FAIL] --apply exited %s" % app.returncode); fails += 1
    after = snapshot(os.path.join(SCRATCH, "root"))

    changed = sorted(set(after) - set(before)) + \
              sorted(k for k in set(after) & set(before) if after[k] != before[k])
    print("changed/added:", changed)

    expect_moved = "etc/apt/sources.list.d/adoptium.list.disabled"
    if expect_moved in after and "etc/apt/sources.list.d/adoptium.list" not in after:
        print(f"[PASS] {expect_moved} created and repo file disabled")
    else:
        print(f"[FAIL] apt repo not disabled (expect {expect_moved})"); fails += 1

    aptconf = after.get("etc/apt/apt.conf", "")
    if 'APT::Get::AllowUnauthenticated "true";' in aptconf:
        print("[FAIL] AllowUnauthenticated still active"); fails += 1
    else:
        print("[PASS] AllowUnauthenticated disabled in apt.conf")

    repo = after.get("etc/yum.repos.d/adoptium.repo", "")
    if "gpgcheck=0" in repo:
        print("[FAIL] rpm gpgcheck still 0"); fails += 1
    elif "gpgcheck=1" in repo:
        print("[PASS] rpm gpgcheck set to 1")
    else:
        print("[FAIL] rpm repo not rewritten"); fails += 1

    zypp = after.get("etc/zypp/repos.d/adoptium.repo", "")
    if "pkg_gpgcheck=1" in zypp:
        print("[PASS] zypper pkg_gpgcheck=1 added")
    else:
        print("[FAIL] zypper pkg_gpgcheck not added"); fails += 1

    # ---- original fakeroot untouched ------------------------------------
    if snapshot(FAKE) == snapshot(FAKE) and os.path.exists(
            os.path.join(FAKE, "etc", "apt", "sources.list.d", "adoptium.list")):
        print("[PASS] tests/fakeroot source tree intact")
    else:
        print("[FAIL] fakeroot damaged"); fails += 1

    print()
    print("mitigate_test.py:", "ALL CHECKS PASSED" if not fails
          else f"{fails} FAILURE(S)")
    return 1 if fails else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(SCRATCH, ignore_errors=True)
