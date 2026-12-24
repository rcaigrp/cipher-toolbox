#!/usr/bin/env python3
"""
check_exposure.py — READ-ONLY exposure check for the *identity/token boundary* class.

The class (see FORESIGHT.md): products build identity/scope/session strings or
trust decisions by concatenating structured data with structural characters
(delimiters, quoting, markup) and later re-parse the result. If the embedded
value is attacker-controlled and is not escaped/encoded, two different
principals can collapse to the same parsed identity (cross-tenant leak), or a
policy written in one format (path rules, URL filters, regexes, proxy filters)
is re-interpreted by a consumer that normalizes differently (authorization
bypass).

This script NEVER sends network requests and NEVER modifies anything. It
scans local text/config artifacts for two signal families:

  A) delimiter-join patterns: f-strings / concatenations that build a key or
     scope string from variables joined by structural delimiters
     (":", "|", "&", "=", ":", ";", "||"), a smell for re-parse confusion.
  B) policy/filter files with known normalization-bypass shapes:
     - nginx regex location rules without anchored patterns or without the
       ~* / ^~ handling teams often miss,
     - Apache <Location> vs <LocationMatch> mismatch candidates,
     - proxy allow/deny lists with wildcard-only patterns.

Usage:
  check_exposure.py [--json] PATH [PATH ...]     (default: current dir)

Exit codes: 0 = no signals, 1 = signals found (triage by hand), 2 = usage error.
"""

import argparse
import json
import os
import re
import sys

TEXT_EXTS = {".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".cs",
             ".conf", ".yaml", ".yml", ".json", ".env", ".rules", ".template",
             ".tmpl", ".html", ".xml", ".properties", ".tf", ".kt", ".rs"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
             "dist", "build", ".mypy_cache", ".pytest_cache", "site-packages"}
MAX_FILE_BYTES = 2 * 1024 * 1024

# A) delimiter-join smells: building key/scope/tenant/session strings by
#    joining variables with structural characters.
JOIN_SMELLS = [
    # Python f-string / % / .format joining of variables with ':' or '|' etc.
    re.compile(r'''f["'][^"']*\{[^}"']*\}[:|&=;]\{[^}]*\}[^"']*["']'''),
    re.compile(r'["\']\s*[:|]\s*["\']\s*\.\s*join\('),
    re.compile(r'''%s[:|&=;]%s'''),
    re.compile(r'''\{0\}[:|&=;]\{1\}'''),
    # Go/Java-style concatenation with a delimiter literal
    re.compile(r'''(\+|\.append\()\s*["'][:|;&=]["']'''),
]

# B) policy-normalization smells (informational: shape review candidates)
POLICY_SMELLS = [
    # nginx: regex location (~ / ~*) — verify anchor and case handling
    re.compile(r'''location\s+~\*?\s+'''),
    # Apache: regex <LocationMatch> next to plain <Location> for same prefix
    re.compile(r'''<LocationMatch\s+'''),
    # Proxy allow lists written as bare wildcards with no path normalization note
    re.compile(r'''(?i)(allow[_-]?list|whitelist|allowed_hosts?)\s*[:=]\s*\[?\s*["']\*'''),
]

# File-level context keywords that raise the priority of a smell.
HOT_WORDS = re.compile(
    r"(?i)(scope|tenant|session|cookie|jwt|token|auth|login|saml|oauth|"
    r"principal|identity|apikey|api_key|permission|acl|policy)")


def scan_file(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(MAX_FILE_BYTES)
    except OSError:
        return []
    findings = []
    lines = text.splitlines()
    for i, line in enumerate(lines, 1):
        for pat in JOIN_SMELLS:
            if pat.search(line):
                findings.append({
                    "file": path, "line": i,
                    "family": "delimiter-join",
                    "hot_context": bool(HOT_WORDS.search(line)),
                    "excerpt": line.strip()[:160],
                })
                break
        for pat in POLICY_SMELLS:
            if pat.search(line):
                findings.append({
                    "file": path, "line": i,
                    "family": "policy-shape-review",
                    "hot_context": bool(HOT_WORDS.search(line)),
                    "excerpt": line.strip()[:160],
                })
                break
    return findings


def walk(paths):
    for p in paths:
        if os.path.isfile(p):
            yield p
        else:
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for f in files:
                    fp = os.path.join(root, f)
                    if os.path.splitext(f)[1].lower() in TEXT_EXTS:
                        try:
                            if os.path.getsize(fp) <= MAX_FILE_BYTES:
                                yield fp
                        except OSError:
                            continue


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("paths", nargs="*", default=["."])
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    missing = [p for p in args.paths if not os.path.exists(p)]
    if missing:
        print("usage error: path does not exist: " + ", ".join(missing),
              file=sys.stderr)
        return 2

    findings = []
    for fp in walk(args.paths):
        findings.extend(scan_file(fp))

    hot = [f for f in findings if f["hot_context"]]
    if args.json:
        print(json.dumps({"total": len(findings),
                          "auth_context_hits": len(hot),
                          "findings": findings}, indent=2))
    else:
        print(f"identity/token-boundary exposure scan (read-only)")
        print(f"scanned: {len(args.paths)} path(s); findings: {len(findings)} "
              f"({len(hot)} in auth/identity context)")
        for f in findings:
            tag = "AUTH-CONTEXT" if f["hot_context"] else f["family"]
            print(f"  [{tag}] {f['file']}:{f['line']}: {f['excerpt']}")
        if not findings:
            print("  no signals — still review token/scope construction by hand; "
                  "absence of smell is not proof of safety.")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
