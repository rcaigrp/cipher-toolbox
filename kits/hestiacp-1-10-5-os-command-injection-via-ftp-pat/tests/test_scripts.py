#!/usr/bin/env python3
"""test_scripts.py - test check_exposure.py and mitigate.py in DRY-RUN only.

Builds a synthetic HestiaCP data tree in a temp dir and points the read-only
checks at it with --data-root, so the filesystem/verdict logic is exercised
without a real HestiaCP install. Also starts a throwaway local listener on a
high port to exercise the "panel port exposed" branch. Nothing is modified
anywhere: mitigate.py is only ever run without --apply.
"""
import os
import socket
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
CHECK = os.path.join(KIT, "check_exposure.py")
MITIGATE = os.path.join(KIT, "mitigate.py")
PORT = 18083  # unlikely to be in use; purely local

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}{(' - ' + detail) if detail and not cond else ''}")


def run(args):
    p = subprocess.run([sys.executable] + args, capture_output=True, text=True, timeout=120)
    return p.returncode, p.stdout + p.stderr


def synthetic_tree(td):
    root = os.path.join(td, "root")
    udir = os.path.join(root, "usr/local/hestia/data/users")
    bdir = os.path.join(root, "usr/local/hestia/bin")
    os.makedirs(udir)
    os.makedirs(bdir)
    # user with two web domains
    os.makedirs(os.path.join(udir, "tenant1", "web", "example.com"))
    os.makedirs(os.path.join(udir, "tenant1", "web", "example.org"))
    # user with no web domains
    os.makedirs(os.path.join(udir, "tenant2"))
    # a fake vulnerable script (inert text; never executed)
    with open(os.path.join(bdir, "v-change-web-domain-ftp-path"), "w") as f:
        f.write("#!/bin/bash\n# v-change-web-domain-ftp-path (synthetic test stub)\n")
    return root


def test_check_exposure():
    print("\n== check_exposure.py ==")
    with tempfile.TemporaryDirectory() as td:
        root = synthetic_tree(td)
        rc, out = run([CHECK, "--data-root", root, "--port", str(PORT)])
        check("runs without traceback", "Traceback" not in out, out[-500:])
        check("exit code 0 on INFO-only host", rc == 0, f"rc={rc}")
        check("reports missing hestiacp package", "not found via dpkg-query" in out)
        check("detects synthetic vulnerable script", "present" in out and "v-change-web-domain-ftp-path" in out)
        check("lists tenant1 with both domains", "tenant1" in out and "example.com" in out and "example.org" in out)
        check("does not list tenant2 (no web dir)", "tenant2" not in out)
        check("prints a verdict line", "Overall:" in out)

    # live listener on PORT -> expect HIGH finding for public bind
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("0.0.0.0", PORT))
        srv.listen(1)
    except OSError as e:
        print(f"  (skip listener test: cannot bind {PORT}: {e})")
        srv.close()
        return
    try:
        rc, out = run([CHECK, "--port", str(PORT)])
        check("listener test: detects port listening", str(PORT) in out)
        check("listener test: raises HIGH for 0.0.0.0 bind", "HIGH" in out, out[-800:])
        check("listener test: exit code 1 when HIGH present", rc == 1, f"rc={rc}")
    finally:
        srv.close()


def test_mitigate():
    print("\n== mitigate.py (DRY-RUN only, never --apply) ==")
    rc, out = run([MITIGATE])
    check("runs without traceback", "Traceback" not in out, out[-800:])
    check("exit code 0", rc == 0, f"rc={rc}")
    check("states DRY-RUN mode", "DRY-RUN" in out)
    check("never runs ufw (dry run prints only)", "[DRY-RUN] would run: ufw" in out or "ufw not installed" in out)
    check("all four steps reported", all(s in out for s in ("[1] upgrade", "[2] restrict-panel", "[3] audit-sudoers", "[4] audit-tenant-users")))
    check("no accidental APPLY lines", "[APPLY]" not in out)

    with tempfile.TemporaryDirectory() as td:
        root = synthetic_tree(td)
        # mitigate has no --data-root; verify tenant audit still runs safely on this host
        rc2, out2 = run([MITIGATE, "--skip", "upgrade", "--skip", "restrict-panel"])
        check("--skip works for upgrade/restrict-panel", "[skip] upgrade" in out2 and "[skip] restrict-panel" in out2)
        check("audit steps still run when others skipped", "[3] audit-sudoers" in out2 and "[4] audit-tenant-users" in out2)
        check("dry-run again, no APPLY", "[APPLY]" not in out2 and rc2 == 0)

    rc3, out3 = run([MITIGATE, "--help"])
    check("--help works", rc3 == 0 and "--apply" in out3)


if __name__ == "__main__":
    test_check_exposure()
    test_mitigate()
    print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
    if FAIL:
        print("FAILED:", FAIL)
    sys.exit(1 if FAIL else 0)
