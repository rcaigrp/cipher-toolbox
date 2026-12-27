#!/usr/bin/env python3
"""mitigate.py - DRY-RUN-by-default hardening/workaround for HestiaCP CVE-2026-160185.

Implements the vendor guidance (GHSA-jhgf-cvhh-vr4x / release 1.10.6) as concrete,
reviewable steps. Every action is PRINTED ONLY by default. Nothing is executed unless
you pass --apply. This script never writes exploit/attack code and never runs any
HestiaCP mutating command itself - it only shells out to well-known, documented
system tools (apt, ufw) for patching and for restricting the panel port.

Actions (each independently skippable with --skip <step>):
  1. upgrade       Upgrade the HestiaCP package to >= 1.10.6 via apt (the real fix).
  2. restrict-panel Restrict the HestiaCP panel port (default 8083) to an allow-list of
                   admin networks via ufw, so untrusted tenants/unknown IPs cannot reach
                   the panel while you work out whether hosts are patched.
  3. audit-sudoers Inspect (read-only) the sudoers grant that lets the HestiaCP web user
                   invoke /usr/local/hestia/bin/* as root without a password - the
                   precondition that makes this script a tenant-to-root escalation. This
                   step only prints findings; it never edits sudoers.
  4. audit-tenant-users Read-only listing of HestiaCP users with a web domain (the
                   population the advisory says is at privesc risk).

Usage:
  ./mitigate.py                     # dry run: print every planned action, change nothing
  ./mitigate.py --apply             # actually perform the non-skipped actions
  ./mitigate.py --skip audit-sudoers --skip audit-tenant-users
  ./mitigate.py --panel-allow 10.0.0.0/8,192.168.1.0/24
"""

import argparse
import os
import shutil
import subprocess
import sys

FIXED_VERSION = "1.10.6"
DEFAULT_PANEL_PORT = 8083
HESTIA_BIN_DIR = "/usr/local/hestia/bin"
HESTIA_DATA_DIR = "/usr/local/hestia/data/users"
SUDOERS_DROPIN_GLOB = "/etc/sudoers.d/*hestia*"


def run(cmd, apply, reason):
    """Print the command. If apply, run it; otherwise do nothing. Returns exit code (0 for dry-run)."""
    printable = " ".join(cmd)
    if not apply:
        print(f"    [DRY-RUN] would run: {printable}")
        return 0
    print(f"    [APPLY] running: {printable}")
    try:
        p = subprocess.run(cmd)
        return p.returncode
    except FileNotFoundError:
        print(f"    [ERROR] command not found: {cmd[0]}")
        return 127


def run_readonly(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return p.returncode, p.stdout + p.stderr
    except FileNotFoundError:
        return 127, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "timed out"


def step_upgrade(apply):
    print("\n[1] upgrade: HestiaCP -> >= %s" % FIXED_VERSION)
    rc, out = run_readonly(["dpkg-query", "-W", "-f=${Version}", "hestiacp"])
    if rc != 0 or not out.strip():
        print("    hestiacp package not installed here; nothing to upgrade. (Verify install method manually.)")
        return True
    print(f"    installed version: {out.strip()}")
    print(f"    Plan: apt-get update && apt-get install --only-upgrade hestiacp")
    print(f"    (Confirm 1.10.6 or later is in your configured repo before applying; if not,")
    print(f"     follow HestiaCP's documented upgrade procedure for your install channel.)")
    if apply:
        run(["apt-get", "update"], apply, "refresh package index")
        run(["apt-get", "install", "--only-upgrade", "-y", "hestiacp"], apply, "upgrade hestiacp")
        rc2, out2 = run_readonly(["dpkg-query", "-W", "-f=${Version}", "hestiacp"])
        print(f"    post-apply version: {out2.strip() if out2.strip() else '(unknown)'}")
    return True


def step_restrict_panel(apply, port, allow_list):
    print(f"\n[2] restrict-panel: gate HestiaCP panel port {port} to admin networks {allow_list}")
    if shutil.which("ufw") is None:
        print("    ufw not installed on this host; skipping (use your distro's firewall tool instead).")
        return True
    rc, out = run_readonly(["ufw", "status"])
    active = "Status: active" in out
    print(f"    ufw active: {active}")
    # ufw is first-match-wins, so allow the admin networks BEFORE the blanket deny.
    planned = [["ufw", "allow", "from", net, "to", "any", "port", str(port), "proto", "tcp"] for net in allow_list]
    planned.append(["ufw", "deny", "from", "any", "to", "any", "port", str(port), "proto", "tcp"])
    for cmd in planned:
        run(cmd, apply, "panel port gating rule")
    if not active:
        run(["ufw", "--force", "enable"], apply, "enable ufw")
    print("    NOTE: restricting the panel port reduces who can reach the tenant login surface;")
    print("    it does NOT patch the injection itself - step 1 (upgrade) is still required.")
    return True


def step_audit_sudoers():
    print("\n[3] audit-sudoers (READ-ONLY, never edits):")
    rc, out = run_readonly(["bash", "-c", f"grep -Ril 'hestia' /etc/sudoers.d/ 2>/dev/null"])
    files = [f for f in out.splitlines() if f.strip()]
    if not files:
        print("    no sudoers drop-in mentioning 'hestia' found under /etc/sudoers.d/")
    for f in files:
        print(f"    file: {f}")
        rc2, content = run_readonly(["bash", "-c", f"grep -n 'NOPASSWD' '{f}' 2>/dev/null"])
        for line in content.splitlines():
            print(f"      {line}")
    print("    The advisory notes the panel web user gets a blanket NOPASSWD sudoers grant over")
    print("    /usr/local/hestia/bin/*, which is what lets a tenant-triggered HESTIA script run as")
    print("    root. Review this grant and confirm it is still needed as-is; do not narrow it")
    print("    without testing HestiaCP upgrades/web flows - changing it can break the panel.")
    print("    (This step makes no changes.)")
    return True


def step_audit_tenant_users():
    print("\n[4] audit-tenant-users (READ-ONLY):")
    if not os.path.isdir(HESTIA_DATA_DIR):
        print(f"    {HESTIA_DATA_DIR} not present - nothing to enumerate here.")
        return True
    risky = []
    try:
        for user in sorted(os.listdir(HESTIA_DATA_DIR)):
            web = os.path.join(HESTIA_DATA_DIR, user, "web")
            if os.path.isdir(web):
                domains = [d for d in os.listdir(web) if os.path.isdir(os.path.join(web, d))]
                if domains:
                    risky.append((user, domains))
    except PermissionError:
        print("    permission denied reading HestiaCP data dir; run with sudo for full enumeration.")
        return True
    if not risky:
        print("    no users with a populated web/ directory found (or none readable).")
    else:
        print(f"    {len(risky)} user(s) with web domains (potential privesc population per advisory):")
        for user, domains in risky:
            print(f"      {user}: {', '.join(domains)}")
    print("    Cross-check against your tenant roster + FTP account list: per GHSA-jhgf-cvhh-vr4x,")
    print("    the CVE requires an authenticated NON-ADMIN user that already has a web domain AND")
    print("    an FTP account. On any host still <= %s, treat those accounts as a root-privesc" % FIXED_VERSION)
    print("    risk population, not just 'at risk'.")
    return True


def main():
    parser = argparse.ArgumentParser(description="DRY-RUN hardening/workaround for HestiaCP CVE-2026-160185.")
    parser.add_argument("--apply", action="store_true", help="actually perform actions (default: dry run, print only)")
    parser.add_argument("--panel-allow", default="127.0.0.1",
                         help="comma-separated admin network(s) allowed to reach the panel port (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=DEFAULT_PANEL_PORT, help=f"panel port (default {DEFAULT_PANEL_PORT})")
    parser.add_argument("--skip", action="append", default=[],
                         help="step name(s) to skip; repeatable. Steps: upgrade, restrict-panel, audit-sudoers, audit-tenant-users")
    args = parser.parse_args()

    mode = "APPLY" if args.apply else "DRY-RUN (nothing will change)"
    print(f"HestiaCP CVE-2026-160185 mitigation - {os.uname().nodename} - mode: {mode}")
    allow_list = [x.strip() for x in args.panel_allow.split(",") if x.strip()]
    skipped = set(args.skip)

    steps = [
        ("upgrade", lambda: step_upgrade(args.apply)),
        ("restrict-panel", lambda: step_restrict_panel(args.apply, args.port, allow_list)),
        ("audit-sudoers", lambda: step_audit_sudoers()),
        ("audit-tenant-users", lambda: step_audit_tenant_users()),
    ]
    for name, fn in steps:
        if name in skipped:
            print(f"\n[skip] {name}")
            continue
        fn()

    print("\nDone. " + ("Changes were APPLIED." if args.apply else "This was a DRY RUN - re-run with --apply to make changes."))
    return 0


if __name__ == "__main__":
    sys.exit(main())
