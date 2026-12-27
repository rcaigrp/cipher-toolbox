#!/usr/bin/env python3
"""check_exposure.py - READ-ONLY exposure check for HestiaCP CVE-2026-160185.

Checks THIS machine only (never contacts any other host):
  * Is the HestiaCP package installed, and at what version vs the fixed version (1.10.6)?
  * Does bin/v-change-web-domain-ftp-path exist (i.e. is the vulnerable script present)?
  * Is the HestiaCP panel port (default 8083) listening, and on what address (0.0.0.0/:: =
    publicly reachable vs 127.0.0.1 = local-only)?
  * Is a host firewall (ufw/nftables/iptables) active, and does it gate the panel port?
  * Lists non-admin HestiaCP users that have a web domain (read-only directory listing of
    HestiaCP's own data tree) - these are exactly the tenant accounts that are a
    tenant-to-root privesc risk for this CVE.

This script makes NO changes and requires no privileges; it only reads files and runs
read-only system queries (dpkg-query, ss, ufw status, directory listing). It never runs
any HestiaCP mutating command.
"""

import argparse
import os
import shutil
import subprocess
import sys

FIXED_VERSION = "1.10.6"
HESTIA_BIN_DIR = "/usr/local/hestia/bin"
HESTIA_DATA_DIR = "/usr/local/hestia/data/users"
# --data-root lets a test/CI run point the filesystem checks at a synthetic tree.
# It is a testing affordance only; the defaults are the real HestiaCP paths.
DATA_ROOT = None
HESTIA_CONF = "/etc/hestiacp/hestiacp.conf"
DEFAULT_PANEL_PORT = 8083


def bin_dir():
    return os.path.join(DATA_ROOT, "usr/local/hestia/bin") if DATA_ROOT else HESTIA_BIN_DIR


def users_data_dir():
    return os.path.join(DATA_ROOT, "usr/local/hestia/data/users") if DATA_ROOT else HESTIA_DATA_DIR


def run(cmd, timeout=15):
    """Run a read-only command; return (exit_code, stdout+stderr). Never raises."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, (p.stdout + p.stderr)
    except FileNotFoundError:
        return 127, f"command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, f"timed out: {' '.join(cmd)}"


def parse_version_tuple(v):
    parts = []
    for chunk in v.split("-")[0].split("."):
        num = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(num) if num else 0)
    return tuple(parts)


def check_version(findings):
    print("== HestiaCP version ==")
    rc, out = run(["dpkg-query", "-W", "-f=${Version}", "hestiacp"])
    if rc != 0 or not out.strip():
        findings.append(("INFO", "HestiaCP package (hestiacp) not found via dpkg-query on this host. "
                                 "Not installed here, or installed some other way (e.g. from source / a "
                                 "different package name) - verify manually."))
        print("  hestiacp package: not found via dpkg-query")
        return None
    version = out.strip()
    print(f"  installed version: {version}")
    try:
        installed = parse_version_tuple(version)
        fixed = parse_version_tuple(FIXED_VERSION)
    except Exception:
        findings.append(("WARN", f"Could not parse installed version '{version}' - compare to {FIXED_VERSION} manually."))
        return version
    if installed < fixed:
        findings.append(("CRITICAL", f"HestiaCP {version} is older than the fixed release {FIXED_VERSION}. "
                                     f"Vulnerable to CVE-2026-160185 (v-change-web-domain-ftp-path command injection, "
                                     f"tenant-to-root). Upgrade to >= {FIXED_VERSION} (see vendor advisory GHSA-jhgf-cvhh-vr4x)."))
    else:
        findings.append(("OK", f"HestiaCP {version} is >= {FIXED_VERSION}: this specific CVE should be patched here."))
    return version


def check_vulnerable_script(findings):
    print("\n== Vulnerable script present? ==")
    script = os.path.join(bin_dir(), "v-change-web-domain-ftp-path")
    if os.path.isfile(script):
        findings.append(("INFO", f"{script} exists on this host. If version < {FIXED_VERSION}, this is the exact "
                                 f"script named in CVE-2026-160185 - confirm the installed patch level, don't rely "
                                 f"on the filename alone."))
        print(f"  {script}: present")
    else:
        print(f"  {script}: not present (HestiaCP not installed at the standard path, or already removed)")


def check_listeners(findings, panel_port):
    print(f"\n== Panel port ({panel_port}) exposure ==")
    if shutil.which("ss") is None:
        findings.append(("WARN", "'ss' not available on this host; could not check listening sockets."))
        return
    rc, out = run(["ss", "-ltnp"])
    found_lines = [line for line in out.splitlines() if f":{panel_port}" in line]
    if not found_lines:
        print(f"  nothing found listening on :{panel_port}")
        return
    for line in found_lines:
        print(f"  {line.strip()}")
    public_bind = any(("0.0.0.0:" + str(panel_port)) in line or ("[::]:" + str(panel_port)) in line or ("*:" + str(panel_port)) in line
                      for line in found_lines)
    if public_bind:
        findings.append(("HIGH", f"HestiaCP panel port {panel_port} is listening on a public address (0.0.0.0/::/all). "
                                 f"Until the panel is restricted to admin networks/VPN, any reachable client (not just "
                                 f"the localhost) can attempt to reach the login/tenant surface involved in "
                                 f"CVE-2026-160185. Restrict access (see mitigate.py) and/or ensure the panel is fully "
                                 f"patched first."))
    else:
        findings.append(("OK", f"Panel port {panel_port} is listening only on a loopback/local address (not 0.0.0.0/::)."))


def check_firewall(findings, panel_port):
    print("\n== Host firewall ==")
    ufw_active = False
    if shutil.which("ufw"):
        rc, out = run(["ufw", "status"])
        active = "Status: active" in out
        ufw_active = active
        print(f"  ufw status output (first lines):")
        for line in out.splitlines()[:12]:
            print(f"    {line}")
        if active:
            panel_rule = [l for l in out.splitlines() if str(panel_port) in l]
            if panel_rule:
                print(f"  rules mentioning port {panel_port}: {panel_rule}")
            else:
                findings.append(("INFO", f"ufw is active but no rule specifically mentions port {panel_port}. "
                                         f"Check the default incoming policy and whether {panel_port} is otherwise allowed."))
        else:
            findings.append(("WARN", "ufw is present but not active - no host firewall gating local listeners was confirmed."))
    else:
        print("  ufw not installed")
    if not ufw_active:
        rc, out = run(["nft", "list", "ruleset"])
        if rc != 0:
            findings.append(("INFO", "Neither ufw (active) nor nftables rules were confirmed on this host. "
                                     "Panel port exposure (if any) is not gated by a host firewall."))
        else:
            print("  nftables ruleset present (inspect manually for panel-port gating)")


def check_tenant_users(findings):
    print("\n== Non-admin HestiaCP users with a web domain (read-only listing) ==")
    udir = users_data_dir()
    if not os.path.isdir(udir):
        print(f"  {udir} not present - skipping (HestiaCP not installed here)")
        return
    try:
        users = sorted(os.listdir(udir))
    except PermissionError:
        findings.append(("INFO", f"Could not read {udir} (permissions) - run as root or with sudo to enumerate."))
        print(f"  {udir}: permission denied")
        return
    risky = []
    for user in users:
        web_dir = os.path.join(udir, user, "web")
        if not os.path.isdir(web_dir):
            continue
        try:
            doms = [x for x in os.listdir(web_dir) if os.path.isdir(os.path.join(web_dir, x))]
        except PermissionError:
            continue
        if doms:
            risky.append((user, doms))
    if not risky:
        print("  no users with a populated web/ directory found (or none readable)")
        return
    print(f"  users with web domains configured: {len(risky)}")
    for user, doms in risky:
        print(f"    {user}: {', '.join(sorted(doms))}")
    findings.append(("INFO", f"{len(risky)} local HestiaCP user(s) have web domains configured. Per the advisory "
                             f"(GHSA-jhgf-cvhh-vr4x), the CVE needs an authenticated non-admin user that already has a "
                             f"web domain AND an FTP account to escalate to root - cross-check this list against your "
                             f"tenant roster and FTP account list, since those accounts are the privesc risk population "
                             f"on any host still <= {FIXED_VERSION}."))


def main():
    parser = argparse.ArgumentParser(description="READ-ONLY exposure check for HestiaCP CVE-2026-160185. Makes no changes.")
    parser.add_argument("--port", type=int, default=DEFAULT_PANEL_PORT, help=f"HestiaCP panel port to check (default {DEFAULT_PANEL_PORT})")
    parser.add_argument("--data-root", metavar="PATH", default=None,
                        help="testing only: read HestiaCP files under PATH instead of / (used by tests/) to exercise the checks")
    args = parser.parse_args()

    global DATA_ROOT
    DATA_ROOT = args.data_root

    print(f"HestiaCP CVE-2026-160185 exposure check - {os.uname().nodename} - READ ONLY, this machine only\n")

    findings = []
    check_version(findings)
    check_vulnerable_script(findings)
    check_listeners(findings, args.port)
    check_firewall(findings, args.port)
    check_tenant_users(findings)

    print("\n== Verdict ==")
    order = {"CRITICAL": 0, "HIGH": 1, "WARN": 2, "INFO": 3, "OK": 4}
    findings.sort(key=lambda f: order.get(f[0], 5))
    if not findings:
        print("No findings (HestiaCP not detected on this host, nothing to check).")
    worst = findings[0][0] if findings else "OK"
    for level, msg in findings:
        print(f"  [{level}] {msg}")
    print(f"\nOverall: {worst if worst != 'OK' else 'OK - nothing actionable found'}")
    return 0 if worst in ("OK", "INFO") else 1


if __name__ == "__main__":
    sys.exit(main())
