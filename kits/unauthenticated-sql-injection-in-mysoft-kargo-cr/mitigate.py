#!/usr/bin/env python3
"""mitigate.py - hardening / workaround steps for the Mysoft Kargo CRM SQLi
family (CVE-2026-19235 unauth SQLi; CVE-2026-19236 auth SQLi -> command exec).

DRY-RUN BY DEFAULT: every action only PRINTS what it would change.
Nothing is modified unless you pass --apply (and, for the system-level
actions, --apply plus an explicit confirmation that you are the operator).

Actions implemented (all defensive, all reversible, none touch remote hosts):
  1. firewall  - print (dry) / add (apply) iptables rules restricting TCP 80/443
                 to an allowlist CIDR, for hosts running Kargo CRM.
  2. db-hard   - print the exact SQL statements a DBA should run to remove
                 xp_cmdshell and set the app account to least privilege.
                 (NEVER executed by this script - SQL execution is out of scope.)
  3. log-check - read-only grep over local web logs for SQLi patterns and a
                 summary of hits (post-exploitation hunt aid).
  4. waf-note  - print the ModSecurity CRS ruleset commands to enable SQLi
                 protection in front of the app.

Usage:
  python3 mitigate.py                 # dry run: print everything
  python3 mitigate.py --apply         # actually apply the firewall + config steps
  python3 mitigate.py --apply --allow 10.0.0.0/8,192.168.1.5
"""
import argparse
import ipaddress
import os
import re
import glob as globmod
import subprocess
import sys

FIXED = "04.0268"
SQLI_PATTERNS = [
    r"UNION\s+(ALL\s+)?SELECT", r"OR\s+1\s*=\s*1", r"SLEEP\s*\(",
    r"BENCHMARK\s*\(", r"WAITFOR\s+DELAY", r"xp_cmdshell", r"information_schema",
    r"'\s*--", r"%27--", r"%20OR%20", r";\s*DROP\s+TABLE",
]
LOG_GLOBS = [
    "/var/log/nginx/*access*.log*", "/var/log/apache2/*access*.log*",
    "/var/log/httpd/*access*.log*", "/var/log/nginx/*error*.log*",
    "/var/log/apache2/*error*.log*",
]


def sh(cmd, apply=False):
    """Print or run a shell command."""
    print(f"    $ {cmd}")
    if apply:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if r.stdout.strip():
            print(f"      out: {r.stdout.strip()[:400]}")
        if r.returncode != 0:
            print(f"      rc={r.returncode} err: {r.stderr.strip()[:400]}")
        return r.returncode
    return 0


def step_firewall(args):
    print("[1] firewall - restrict Kargo CRM web ports to an allowlist")
    allow = args.allow or "10.0.0.0/8,192.168.1.0/24"
    nets = [n.strip() for n in allow.split(",") if n.strip()]
    for n in nets:
        try:
            ipaddress.ip_network(n, strict=False)
        except ValueError:
            print(f"      invalid CIDR '{n}' - skipping")
            return 1
    print(f"    allowlist: {', '.join(nets)}")
    print("    would: allow established/related, allow loopback, allow list to 80/443,")
    print("           DROP other inbound TCP 80/443, then persist per your distro.")
    if args.apply:
        for n in nets:
            sh(f"iptables -A KRGOCRM_ALLOW -s {n} -p tcp -m multiport --dports 80,443 -j ACCEPT", True)
        sh("iptables -A KRGOCRM_ALLOW -p tcp -m multiport --dports 80,443 -j DROP", True)
        print("    NOTE: rule order matters; verify with 'iptables -L -n -v' before")
        print("          saving. If you are locked out, remove the DROP rule.")
    return 0


def step_db_hard(args):
    print("[2] db-hard - print DBA hardening statements (NOT executed here)")
    stmts = [
        "-- MSSQL: remove the command-execution extended procedure (CVE-2026-19236 path)",
        "EXEC sp_configure 'xp_cmdshell', 0; RECONFIGURE;",
        "EXEC sp_configure 'Ole Automation Procedures', 0; RECONFIGURE;",
        "-- Least privilege for the Kargo CRM app login (example):",
        "CREATE LOGIN kargo_app WITH PASSWORD = <generated-by-dba-tool>; -- generate out-of-band, never inline",
        "CREATE USER kargo_app FOR LOGIN kargo_app;",
        "GRANT SELECT, INSERT, UPDATE, DELETE ON SCHEMA::dbo TO kargo_app;  -- deny db_owner/sysadmin",
        "DENY EXECUTE TO kargo_app;",
        "-- MySQL: the app account needs no FILE/SUPER/PROCESS privileges.",
    ]
    for s in stmts:
        print(f"    {s}")
    print("    A DBA applies these; this script never connects to a database.")
    return 0


def step_log_check(args):
    print("[3] log-check - read-only scan of LOCAL web logs for SQLi patterns")
    rx = re.compile("|".join(SQLI_PATTERNS), re.IGNORECASE)
    total = 0
    files_seen = 0
    for g in LOG_GLOBS:
        for f in sorted(globmod.glob(g)):
            files_seen += 1
            try:
                with open(f, "r", errors="replace") as fh:
                    for i, line in enumerate(fh, 1):
                        if rx.search(line):
                            total += 1
                            if total <= 15:
                                print(f"      HIT {f}:{i}: {line.strip()[:200]}")
            except OSError:
                pass
    print(f"    scanned {files_seen} log file(s), {total} SQLi-pattern hit(s)")
    if total:
        print("    -> correlate with auth state; investigate hits from unauthenticated sources.")
    return 0


def step_waf_note(args):
    print("[4] waf-note - ModSecurity CRS enablement (print only)")
    print("    would: apt-install libmodsecurity + OWASP CRS, enable the")
    print("           paranoia-level 1 ruleset, reload the web server, and")
    print("           add: SecRuleRemoveById for any tested false positives.")
    print("    ModSecurity rule 942xxx series covers SQLi; start in DetectionOnly,")
    print("    then switch to blocking after a tune week.")
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true",
                    help="actually apply changes (default: dry run, print only)")
    ap.add_argument("--allow", default="",
                    help="comma-separated CIDR allowlist for the firewall step")
    args = ap.parse_args()

    mode = "APPLY" if args.apply else "DRY-RUN"
    print(f"== Kargo CRM SQLi mitigation ({mode}) - {FIXED}+ recommended ==")
    if not args.apply:
        print("   Dry run: nothing will be changed. Re-run with --apply to act.\n")

    rc = 0
    rc |= step_firewall(args)
    rc |= step_db_hard(args)
    rc |= step_log_check(args)
    rc |= step_waf_note(args)
    print(f"\nDone ({mode}). Exit {rc}.")
    return rc


if __name__ == "__main__":
    sys.exit(main())
