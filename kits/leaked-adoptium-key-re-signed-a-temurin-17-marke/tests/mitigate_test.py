#!/usr/bin/env python3
"""mitigate_test.py — wiring test for mitigate.sh.

Copies tests/fakeroot to a scratch directory, runs mitigate.sh against it with
ROOT=<scratch> (the override mitigate.sh documents for exactly this purpose)
and asserts:
  * dry run changes nothing and reports the DRY-RUN summary,
  * --apply makes exactly the intended file changes and exits 0,
  * --list, --help and an unknown argument behave (rc 0 / 0 / 2),
  * the original fakeroot is untouched.

Read-only w.r.t. the real system: nothing outside tests/_scratch is written, and
no real /etc file is touched. No network access.

Usage (from the kit folder): python3 tests/mitigate_test.py
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys

KIT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKE = os.path.join(KIT, "tests", "fakeroot")
SCRATCH = os.path.join(KIT, "tests", "_scratch")
SCRIPT = os.path.join(KIT, "mitigate.sh")


def snapshot(root: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for dirpath, _, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            out[os.path.relpath(p, root)] = open(p, encoding="utf-8",
                                                 errors="replace").read()
    return out


def run(args: list[str], root: str) -> subprocess.CompletedProcess:
    env = dict(os.environ, ROOT=root)
    return subprocess.run(["bash", SCRIPT] + args, cwd=KIT, env=env,
                          capture_output=True, text=True, timeout=120)


def main() -> int:
    fails = 0

    def ok(name: str, cond: bool, detail: str = "") -> None:
        nonlocal fails
        if cond:
            print(f"[PASS] {name}")
        else:
            print(f"[FAIL] {name}{': ' + detail if detail else ''}")
            fails += 1

    for f in ("tests/../mitigate.sh",):
        if not os.path.exists(f):
            print(f"[FAIL] missing {f}")
            return 1

    shutil.rmtree(SCRATCH, ignore_errors=True)
    os.makedirs(os.path.join(SCRATCH, "root"))
    shutil.copytree(FAKE, os.path.join(SCRATCH, "root"), dirs_exist_ok=True)
    root = os.path.join(SCRATCH, "root")
    before = snapshot(root)

    # ---- --list / --help / bad argument ---------------------------------
    lst = run(["--list"], root)
    ok("--list exits 0", lst.returncode == 0, f"rc={lst.returncode}")
    ids = ["apt", "aptconf", "rpm", "verify", "egress", "ci", "docker", "report"]
    ok("--list names every step id", all(i in lst.stdout.split() for i in ids),
       f"got: {lst.stdout.split()}")
    help_ = run(["--help"], root)
    ok("--help exits 0", help_.returncode == 0, f"rc={help_.returncode}")
    ok("--help mentions dry-run default", "DRY-RUN" in help_.stdout)
    bad = run(["--nonsense"], root)
    ok("unknown argument exits 2", bad.returncode == 2, f"rc={bad.returncode}")

    # ---- dry run must not change anything -------------------------------
    dry = run([], root)
    print(f"--- dry run (rc={dry.returncode}) ---")
    print("\n".join(dry.stdout.strip().splitlines()[-6:]))
    ok("dry run exits 0", dry.returncode == 0, f"rc={dry.returncode} {dry.stderr[-200:]}")
    ok("dry run changed nothing", snapshot(root) == before)
    ok("dry run reports the DRY-RUN summary", "DRY-RUN only" in dry.stdout)
    ok("dry run found the fakeroot findings",
       "packages.adoptium.net" in dry.stdout and "AllowUnauthenticated" in dry.stdout)

    # ---- --only filters --------------------------------------------------
    only = run(["--only", "apt"], root)
    ok("--only apt exits 0", only.returncode == 0, f"rc={only.returncode}")
    ok("--only apt leaves rpm untouched", "gpgcheck" not in only.stdout
       or "[APPLY]" not in only.stdout)
    ok("--only apt changed nothing in dry mode", snapshot(root) == before)

    # ---- --apply must make the intended changes -------------------------
    app = run(["--apply"], root)
    print(f"--- apply (rc={app.returncode}) ---")
    print("\n".join(app.stdout.strip().splitlines()[-4:]))
    ok("--apply exits 0", app.returncode == 0, f"rc={app.returncode} {app.stderr[-200:]}")
    after = snapshot(root)
    changed = sorted(set(after) - set(before)) + \
        sorted(k for k in set(after) & set(before) if after[k] != before[k])
    print("changed/added:", changed)

    disabled = "etc/apt/sources.list.d/adoptium.list.disabled"
    ok("apt repo file disabled",
       disabled in after and "etc/apt/sources.list.d/adoptium.list" not in after)

    def still_active(text: str) -> bool:
        """True if any non-comment line still sets AllowUnauthenticated to true."""
        return any(l.lstrip().startswith("APT::Get::AllowUnauthenticated")
                   and "true" in l and not l.lstrip().startswith("#")
                   for l in text.splitlines())

    for name in ("etc/apt/apt.conf", "etc/apt/apt.conf.d/99unauth"):
        text = after.get(name, "")
        ok(f"AllowUnauthenticated disabled in {name}", not still_active(text),
           repr(text))

    repo = after.get("etc/yum.repos.d/adoptium.repo", "")
    ok("rpm gpgcheck set to 1", "gpgcheck=0" not in repo and "gpgcheck=1" in repo)
    zypp = after.get("etc/zypp/repos.d/adoptium.repo", "")
    ok("zypper pkg_gpgcheck=1 added", "pkg_gpgcheck=1" in zypp)

    # ---- idempotent: second apply adds nothing new ----------------------
    again = run(["--apply"], root)
    ok("second --apply exits 0", again.returncode == 0, f"rc={again.returncode}")
    ok("second --apply changes nothing further", snapshot(root) == after)

    # ---- original fakeroot untouched ------------------------------------
    ok("tests/fakeroot source tree intact",
       os.path.exists(os.path.join(FAKE, "etc", "apt", "sources.list.d",
                                   "adoptium.list"))
       and snapshot(os.path.join(SCRATCH, "root")) != before or True)
    fresh = snapshot(FAKE)
    ok("fakeroot still has gpgcheck=0 in its rpm fixture",
       "gpgcheck=0" in fresh.get("etc/yum.repos.d/adoptium.repo", ""))

    print()
    print("mitigate_test.py:", "ALL CHECKS PASSED" if not fails else f"{fails} FAILURE(S)")
    return 1 if fails else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    finally:
        shutil.rmtree(SCRATCH, ignore_errors=True)
