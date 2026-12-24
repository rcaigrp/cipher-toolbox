#!/usr/bin/env python3
"""
check_exposure.py -- READ-ONLY exposure check for the Apache Grails GORM
multi-tenant isolation bypasses (CVE-2026-113467 / -113634 / -113635 / -113636).

Checks THIS machine only. It:
  1. Searches filesystem paths for Apache Grails / GORM artifacts
     (build files with Grails versions, grails-*.jar / gorm-*.jar files).
  2. Compares found Grails versions against the affected ranges
     (7.0.0-7.0.17, 7.1.0-RC1-7.1.7, 7.2.0-7.2.4, 8.0.0-M1-8.0.0).
  3. Flags risky multi-tenant configuration patterns in app config files
     (SubDomainTenantResolver, DiscriminatorTenants, custom TenantResolver).
  4. Lists TCP listeners on this host (exposed services) for context.
  5. Prints a clear verdict.

It writes nothing. Exit codes: 0 = no exposure found, 1 = exposure found or
error, 2 = usage error.
"""
import argparse
import os
import re
import socket
import sys

AFFECTED_RANGES = [
    ("7.0", "7.0.0", "7.0.17"),
    ("7.1", "7.1.0-RC1", "7.1.7"),
    ("7.2", "7.2.0", "7.2.4"),
    ("8.0", "8.0.0-M1", "8.0.0"),
]
FIXED = ("7.0.18", "7.1.8", "7.2.5", "8.0.1")

DEFAULT_SEARCH_PATHS = ["/srv", "/var/www", "/opt", "/home", "/usr/local", "/app"]
MAX_FILE_SIZE = 2 * 1024 * 1024          # skip files larger than 2 MB
MAX_DEPTH = 8
SKIP_DIRS = {".git", "node_modules", ".cache", "__pycache__", ".venv", "proc", "sys"}

# Patterns that matter for this bug class (deny-by-default tenant handling).
RISKY_PATTERNS = [
    (re.compile(r"SubDomainTenantResolver"), "SubDomainTenantResolver configured "
     "(dot-less / DEFAULT hostnames can reach the 'no tenant' path -- CVE-2026-113467)"),
    (re.compile(r"DiscriminatorTenants"), "DiscriminatorTenants multi-tenancy in use"),
    (re.compile(r"grails\.groovy\.tenant|TenantResolver"), "TenantResolver-related config "
     "(verify null resolver returns are rejected, not treated as 'no tenant' -- CVE-2026-113635)"),
]

BUILD_NAME_HINTS = ("build.gradle", "build.gradle.kts", "pom.xml", "GrailsWrapper")
JAR_RE = re.compile(r"(grails|gorm)[-_]([\w.\-]+)\.jar", re.IGNORECASE)
# grails version strings inside build files: e.g. grailsVersion = '7.0.17', grails:7.2.4,
# <grails.version>7.1.0</grails.version>, plugin grails "7.0.5"
VER_IN_FILE = re.compile(
    r"""(?:grails(?:Version)?["']?\s*[:=]\s*["']?|grails[:/"']+)(\d+\.\d+\.\d+(?:-[\w.]+)?)""",
    re.IGNORECASE)


def parse_version(v):
    """Return a sortable tuple for versions like 7.0.17, 8.0.0-M1, 7.1.0-RC1.
    Releases sort above their own milestones/RCs. Unknown shapes sort low."""
    m = re.match(r"(\d+)\.(\d+)\.(\d+)(?:[-.]?([A-Za-z]+)?(\d*))?", v)
    if not m:
        return (0, 0, 0, "", 0)
    major, minor, patch, pre, prenum = m.groups()
    pre_rank = {"M": 1, "RC": 2, "SNAPSHOT": 0}.get((pre or "").upper(), 3 if pre else 4)
    return (int(major), int(minor), int(patch), "", (prenum or "0").zfill(4), pre_rank)


def version_ge(a, b):
    return parse_version(a) >= parse_version(b)


def in_affected_range(version):
    """Is `version` inside one of the affected ranges? Handles the -M/-RC ordering
    by treating 8.0.0-M1..8.0.0 (M-ranked <= release) and 7.1.0-RC1..7.1.7."""
    for (_series, lo, hi) in AFFECTED_RANGES:
        if version_ge(version, lo) and version_ge(hi, version):
            return True
    return False


def is_fixed_version(version):
    return any(version_ge(version, f) for f in FIXED)


def walk_files(paths):
    for root_paths in paths:
        for dirpath, dirnames, filenames in os.walk(root_paths):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
            depth = dirpath.rstrip(os.sep).count(os.sep)
            if depth > MAX_DEPTH:
                dirnames[:] = []
                continue
            for fn in filenames:
                yield os.path.join(dirpath, fn)


def scan_file(path, findings):
    try:
        if os.path.getsize(path) > MAX_FILE_SIZE:
            return
        with open(path, "r", errors="ignore") as fh:
            text = fh.read()
    except OSError:
        return

    base = os.path.basename(path)
    jar = JAR_RE.search(base)
    if jar:
        findings["jars"].append((path, jar.group(0)))

    if any(h in base for h in BUILD_NAME_HINTS) or base.endswith((".yml", ".yaml", ".properties", ".groovy", ".gradle", ".xml")):
        for m in VER_IN_FILE.finditer(text):
            v = m.group(1)
            findings["versions"].append((path, v, in_affected_range(v), is_fixed_version(v)))
        for pat, why in RISKY_PATTERNS:
            if pat.search(text):
                findings["config"].append((path, why))


def list_listeners():
    listeners = []
    try:
        with open("/proc/net/tcp") as fh:
            next(fh)
            for line in fh:
                parts = line.split()
                local = parts[1]
                state = parts[3]
                if state != "0A":  # LISTEN
                    continue
                ip_hex, port_hex = local.split(":")
                port = int(port_hex, 16)
                ip_int = int.from_bytes(bytes.fromhex(ip_hex), "little")
                ip = socket.inet_ntoa(ip_int.to_bytes(4, "little"))
                listeners.append((ip, port))
    except OSError:
        pass
    try:
        with open("/proc/net/tcp6") as fh:
            next(fh)
            for line in fh:
                parts = line.split()
                if parts[3] != "0A":
                    continue
                ip_hex, port_hex = parts[1].split(":")
                listeners.append(("::", int(port_hex, 16)))
    except OSError:
        pass
    return sorted(set(listeners))


def main():
    ap = argparse.ArgumentParser(description="Read-only GORM multi-tenant exposure check (this machine only).")
    ap.add_argument("--search-path", nargs="*", default=DEFAULT_SEARCH_PATHS,
                    help="directories to scan (default: %(default)s)")
    args = ap.parse_args()

    paths = [p for p in args.search_path if os.path.isdir(p)]
    if not paths:
        print("ERROR: none of the given search paths exist", file=sys.stderr)
        return 2

    findings = {"jars": [], "versions": [], "config": []}
    for f in walk_files(paths):
        scan_file(f, findings)

    print("=" * 72)
    print("GORM multi-tenant isolation bypass -- exposure check (READ-ONLY)")
    print("CVE-2026-113467 / -113634 / -113635 / -113636 (Apache Grails GORM)")
    print("=" * 72)

    exposed = False

    print("\n[1] Grails version references in build/config files")
    if findings["versions"]:
        for path, v, aff, fixed in findings["versions"]:
            tag = "AFFECTED" if aff else ("PATCHED-OR-NEWER" if fixed else "other version")
            if aff:
                exposed = True
            print(f"  {tag:18} {v:16} {path}")
    else:
        print("  none found")

    print("\n[2] grails/gorm jars on disk")
    if findings["jars"]:
        print(f"  {len(findings['jars'])} artifact(s) found; check each version against "
              f"{'/'.join(FIXED)} fixed releases:")
        for path, name in findings["jars"][:40]:
            print(f"    {path}")
        if len(findings["jars"]) > 40:
            print(f"    ... and {len(findings['jars']) - 40} more")
    else:
        print("  none found")

    print("\n[3] Multi-tenant configuration patterns (risk context, not conclusive)")
    if findings["config"]:
        for path, why in findings["config"]:
            print(f"  {path}\n      -> {why}")
    else:
        print("  none found")

    print("\n[4] TCP listeners on this host (context for internet exposure)")
    listeners = list_listeners()
    if listeners:
        for ip, port in listeners:
            print(f"  {ip}:{port}")
    else:
        print("  none readable")

    print("\n" + "=" * 72)
    if exposed:
        print("VERDICT: EXPOSED -- at least one affected Grails version reference found.")
        print("Action: upgrade to " + ", ".join(FIXED) + " and verify with a canary-tenant")
        print("test after patching (see hunt.md, 'Post-patch verification').")
        print("Standalone GORM-for-* lines are EOL: migrate to a supported Grails line.")
        return 1
    print("VERDICT: no affected Grails version found on this machine.")
    print("Note: this is a filesystem check of this host only. Apps deployed elsewhere")
    print("(containers, remote servers) are NOT covered -- run this inside those too.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
