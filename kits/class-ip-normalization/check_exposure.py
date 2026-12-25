#!/usr/bin/env python3
"""check_exposure.py — read-only exposure check for the IP-normalization class.

Scans a directory tree (default: cwd) for:
  1. Dependency pins of known-vulnerable versions (lockfiles, manifests).
  2. Source patterns that compare a raw, non-canonical IP string against an
     allow/deny set (the differential-parsing decision-key pattern).
  3. IP allow/deny lists in local config files.
  4. Non-canonical IP literals (leading-zero octets, hex IPv4, IPv4-mapped
     IPv6, NAT64, trailing-dot IPv4) in code/config.

It opens no network connections and modifies nothing. Exit code 0 = nothing
found, 1 = findings, 2 = usage error.
"""
import argparse
import os
import re
import stat
import sys

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".cache",
             "site-packages", "dist", "build", ".mypy_cache", ".pytest_cache"}
# Files that DEFINE the patterns (docs, rules, this script) are not exposure.
SELF_FILES = {"check_exposure.py", "FORESIGHT.md", "README.md", "hunt.md"}

# --- vulnerable-version pins -------------------------------------------------
# (name, regex on pinned version, fixed-in description)
PINS = [
    (r"Net-Netmask", r"(\d+)\.(\d+)(?:_0?(\d+))?", "3.000", "CPANSec batch 2026-12-24 (13 CVEs)"),
    (r"\bip-address\b", r"(\d+)\.(\d+)\.(\d+)", "10.2.1 or >=6.7.1", "CVE-2026-54272 mapped/NAT64 SSRF"),
    (r"JSON-YY|json_yy|jsonyy", r"(\d+)\.(\d+)", "0.07", "CVE-2026-130487 stack exhaustion"),
    (r"URI-Template|uritemplate", r"(\d+)\.(\d+)(?:_0?(\d+))?", "0.25", "CVE-2026-158693 NFKC bypass"),
    (r"HTTP-Promise|httppromise", r"(\d+)\.(\d+)\.(\d+)", "0.8.0", "CVE-2026-149924 UAF"),
    (r"JSON-Schema-Validate|jsonschema-validate", r"(\d+)\.(\d+)\.(\d+)", "0.9.3", "CPANSec 2026-12-24 (5 CVEs)"),
    (r"Lemonldap-NG-Portal|lemonldap::ng::portal", r"(\d+)\.(\d+)\.(\d+)", "2.16.11/2.21.7/2.24.0", "CPANSec 2026-12-23 (14 CVEs)"),
]

def pin_vulnerable(module_re, ver_re, fixed):
    """Return True when a pinned version is older than the fixed version.
    Only used for the numeric-comparison cases; Lemonldap fixed-versions are
    branch-specific, so flag anything below 2.16.11/2.21.7/2.24.0 as suspect."""
    return None  # per-module logic below

def version_lt(a, b):
    def parts(v):
        out = []
        for p in v.split("_"):
            out.extend(int(x) for x in re.findall(r"\d+", p) or [0])
        return out
    return parts(a) < parts(b)

def on_patched_line(mod, ver):
    """True when `ver` is at/above the lowest patched release of its own major line."""
    floors = PATCH_FLOORS.get(mod)
    if not floors:
        return False
    major = ver.split(".")[0]
    floor = floors.get(major)
    # No patched release recorded for this line (e.g. 1.x): keep flagging it.
    return floor is not None and not version_lt(ver, floor)

# Some modules ship patched releases on more than one major line, so a single
# "fixed version" cannot describe them (ip-address is fixed in 6.7.1 on the 6.x
# line and 10.2.1 on the 10.x line). Map major line -> lowest patched release on
# that line. A pin is vulnerable only if it is below the floor of ITS OWN line;
# a pin below every listed floor (e.g. 1.9.9) is still vulnerable.
PATCH_FLOORS = {
    "ip-address": {"6": "6.7.1", "10": "10.2.1"},
}

MODULE_CHECKS = {
    "Net-Netmask": ("3.000", "13 CVEs fixed in 3.000 (CPANSec 2026-12-24)"),
    "ip-address": ("10.2.1", "CVE-2026-54272; fixed 10.2.1 (or 6.7.1 for 6.x line)"),
    "JSON-YY": ("0.07", "CVE-2026-130487"),
    "URI-Template": ("0.25", "CVE-2026-158693"),
    "HTTP-Promise": ("0.8.0", "CVE-2026-149924"),
    "JSON-Schema-Validate": ("0.9.3", "5 CVEs fixed in 0.9.3"),
    "Lemonldap-NG-Portal": ("2.24.0", "14 CVEs; fixed 2.16.11 / 2.21.7 / 2.24.0"),
}

# Pin formats: perl dist metadata, npm package.json, python requirements
PIN_PATTERNS = [
    (re.compile(r"Net::Netmask[^0-9]*([\d._]+)"), "Net-Netmask"),
    (re.compile(r"Net-Netmask[^\d]*([\d._]+)"), "Net-Netmask"),
    (re.compile(r"[\"']ip-address[\"']\s*:\s*[\"']~?\s*(?:>=)?\s*v?([\d.]+)"), "ip-address"),
    (re.compile(r"ip-address[=<>~!]+v?([\d.]+)"), "ip-address"),
    (re.compile(r"JSON::YY[^\d]*([\d._]+)"), "JSON-YY"),
    (re.compile(r"URI::Template[^\d]*([\d._]+)"), "URI-Template"),
    (re.compile(r"HTTP::Promise[^\d]*([\d._]+)"), "HTTP-Promise"),
    (re.compile(r"JSON::Schema::Validate[^\d]*([\d._]+)"), "JSON-Schema-Validate"),
    (re.compile(r"Lemonldap::NG::Portal[^\d]*([\d._]+)"), "Lemonldap-NG-Portal"),
]

# --- code patterns: decision-key usage ---------------------------------------
CODE_PATTERNS = [
    (re.compile(r"Net::Netmask|Netmask->new|Netmask::new|Netmask\("), "Net::Netmask in use (check version >= 3.000)"),
    (re.compile(r"(?i)\b(allowed_hosts|allow_list|allowlist|deny_list|denylist|ip_whitelist|ip_allow)\b.{0,60}(ip|addr|remote|forwarded)"), "IP string compared against allow/deny set"),
    (re.compile(r"(?i)contains?\s*\(\s*(?:ip|addr|remote|client|src)"), "contains(ip) style membership test"),
    (re.compile(r"(?i)X[-_]Forwarded[-_]For|X[-_]Real[-_]IP"), "client IP taken from forwarding header"),
    (re.compile(r"(?i)(isPrivate|isLoopback|is_global|isGlobal|type\s*===?\s*['\"]unicast)"), "hand-rolled IP classification (check mapped/NAT64 handling)"),
]

# --- non-canonical IP literals ------------------------------------------------
NONCANON = [
    (re.compile(r"(?<![\d.])(0[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})(?![\d.])"), "leading-zero IPv4 octets"),
    (re.compile(r"(?i)0x[0-9a-f]{1,2}(\.0x[0-9a-f]{1,2}){3}"), "hex-encoded IPv4"),
    (re.compile(r"(?i)::ffff:[0-9a-f.]+"), "IPv4-mapped IPv6"),
    (re.compile(r"(?i)64:ff9b:[0-9a-f:]+"), "NAT64 address"),
    (re.compile(r"(?<![\d.])([0-9]{1,3}(?:\.[0-9]{1,3}){3})\.{2,}"), "trailing-dot IPv4"),
]

TEXT_EXT = {".py", ".js", ".ts", ".pl", ".pm", ".rb", ".go", ".php", ".java",
            ".c", ".h", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg",
            ".conf", ".txt", ".lock", ".md", ".sh", ".ps1", ".tf", ".xml"}
CONFIG_EXT = {".conf", ".ini", ".cfg", ".yml", ".yaml", ".toml"}
MAX_SIZE = 5 * 1024 * 1024


def walk_targets(root):
    """Yield (dirpath, dirnames, filenames) for a file or directory root.

    A single file argument is honoured literally: only that file is returned.
    Directory roots walk as before. Non-regular files (FIFOs, sockets, devices)
    are filtered out here so the read loop can never block on them.
    """
    if os.path.isfile(root):
        # Generator: must yield, not return a list.
        root = os.path.abspath(root)
        yield os.path.dirname(root), [], [os.path.basename(root)]
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        filenames = [f for f in filenames
                     if stat.S_ISREG(_safe_lstat(os.path.join(dirpath, f)).st_mode)]
        yield dirpath, dirnames, filenames


def _safe_lstat(path):
    try:
        return os.stat(path)
    except OSError:
        class _Null:
            st_mode = 0
        return _Null()


def scan_tree(root, findings):
    for dirpath, dirnames, filenames in walk_targets(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in TEXT_EXT or fn in SELF_FILES or dirpath.endswith("/detection"):
                continue
            path = os.path.join(dirpath, fn)
            try:
                st = os.stat(path)
            except OSError:
                continue
            # Only scan regular files. FIFOs/sockets/devices would block open().
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                if st.st_size > MAX_SIZE:
                    continue
                with open(path, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
            except OSError:
                continue
            for i, line in enumerate(lines, 1):
                # 1. version pins
                for rx, mod in PIN_PATTERNS:
                    m = rx.search(line)
                    if m:
                        ver = m.group(1).strip("_")
                        if not ver or not re.search(r"\d", ver):
                            continue
                        fixed, why = MODULE_CHECKS[mod]
                        if version_lt(ver, fixed) and not on_patched_line(mod, ver):
                            findings.append(("VULN-PIN", path, i,
                                             f"{mod} pinned {ver} < fixed {fixed} ({why})"))
                # 2. decision-key code patterns
                for rx, desc in CODE_PATTERNS:
                    if rx.search(line):
                        findings.append(("CODE-PATTERN", path, i, desc))
                # 3. non-canonical IP literals (only in config or strings-ish files)
                if ext in CONFIG_EXT or "test" in fn.lower():
                    for rx, desc in NONCANON:
                        if rx.search(line):
                            findings.append(("NONCANON-IP", path, i, desc))
                # 4. allow/deny lists with IPs in config
                if ext in CONFIG_EXT and re.search(
                        r"(?i)(allow|deny|whitelist|blacklist|trusted).{0,40}((\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{4,})", line):
                    findings.append(("IP-LIST-CONFIG", path, i, "IP allow/deny list entry — review parser strictness"))


def main():
    ap = argparse.ArgumentParser(description="Read-only exposure check for the IP-normalization class")
    ap.add_argument("paths", nargs="*", default=["."], help="files or directories to scan")
    ap.add_argument("--quiet", action="store_true", help="only print findings, not summary")
    args = ap.parse_args()

    findings = []
    files_seen = 0
    for p in args.paths:
        if os.path.isfile(p):
            # Honour a single-file argument literally: scan that file only,
            # not every other file in its directory.
            scan_tree(p, findings)
            files_seen += 1
        elif os.path.isdir(p):
            scan_tree(p, findings)
            files_seen += 1
        else:
            print(f"error: no such path: {p}", file=sys.stderr)
            return 2

    order = {"VULN-PIN": 0, "CODE-PATTERN": 1, "NONCANON-IP": 2, "IP-LIST-CONFIG": 3}
    findings.sort(key=lambda f: (order[f[0]], f[1], f[2]))
    for kind, path, lineno, desc in findings:
        print(f"[{kind}] {path}:{lineno}: {desc}")
    if not args.quiet:
        print(f"\nscanned tree rooted at: {', '.join(args.paths)}")
        print(f"findings: {len(findings)} "
              f"(vuln pins: {sum(1 for f in findings if f[0]=='VULN-PIN')}, "
              f"code patterns: {sum(1 for f in findings if f[0]=='CODE-PATTERN')}, "
              f"non-canonical IP: {sum(1 for f in findings if f[0]=='NONCANON-IP')}, "
              f"config IP lists: {sum(1 for f in findings if f[0]=='IP-LIST-CONFIG')})")
        if findings:
            print("Read Foresight.md 'What a team should do NOW' for remediation.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
