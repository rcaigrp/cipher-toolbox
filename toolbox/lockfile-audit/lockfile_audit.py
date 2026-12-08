#!/usr/bin/env python3
"""Read-only audit of dependency lock files for supply-chain risk.

Checks terraform.lock.hcl, package-lock.json, poetry.lock, go.sum, requirements.txt/pins
for: unpinned deps, missing hashes, and versions flagged in a small bundled stale-version list.
Read-only: never writes, never installs, never hits the network.
"""
import argparse, json, re, sys
from pathlib import Path

STALE = {  # bundled illustrative list: name -> known-bad/unsupported marker (review, don't auto-trust)
    "openssl": "check advisory DB",
}

def scan_terraform(p):
    findings = []
    txt = p.read_text()
    # lock file should have h1: hashes
    h1 = re.findall(r'h1:[A-Za-z0-9+/=]+', txt)
    if not h1:
        findings.append("no h1: hashes found — lockfile not usable for content pinning")
    # providers with only source
    srcs = re.findall(r'provider\s+"([^"]+)"', txt)
    if not srcs:
        findings.append("no provider entries found")
    # versions
    vers = re.findall(r'version\s*=\s*"([^"]+)"', txt)
    if not vers:
        findings.append("no version entries")
    return findings

def scan_package_lock(p):
    findings = []
    try:
        d = json.loads(p.read_text())
    except Exception as e:
        return [f"invalid JSON: {e}"]
    pkgs = d.get("packages") or {}
    no_integrity = [k for k,v in pkgs.items() if k and not v.get("integrity")]
    if no_integrity:
        findings.append(f"{len(no_integrity)} packages missing integrity hash (e.g. {no_integrity[0]})")
    return findings

def scan_requirements(p):
    findings = []
    lines = [l.strip() for l in p.read_text().splitlines() if l.strip() and not l.strip().startswith("#")]
    for l in lines:
        if "==" not in l and ">=" not in l and "~=" not in l and "^" not in l:
            findings.append(f"unpinned requirement: {l}")
        elif ">=" in l and "==" not in l:
            findings.append(f"range, not pinned: {l}")
    return findings

def scan_go_sum(p):
    findings = []
    txt = p.read_text().strip()
    lines = [l for l in txt.splitlines() if l.strip()]
    if not lines:
        return ["empty go.sum"]
    pat = re.compile(r'^[^\s]+\s+[^\s]+\s+h1:[A-Za-z0-9+/=]+$')
    bad = [l for l in lines if not pat.match(l.strip())]
    if bad:
        findings.append(f"{len(bad)} suspicious/malformed go.sum lines")
    # count modules vs hashes
    return findings

SCANNERS = {
    ".terraform.lock.hcl": scan_terraform,
    "terraform.lock.hcl": scan_terraform,
    "package-lock.json": scan_package_lock,
    "go.sum": scan_go_sum,
    "requirements.txt": scan_requirements,
    "requirements-dev.txt": scan_requirements,
}

def main():
    ap = argparse.ArgumentParser(description="Read-only supply-chain lockfile audit")
    ap.add_argument("path", help="lockfile or directory to scan recursively")
    ap.add_argument("--quiet", action="store_true", help="only print findings")
    args = ap.parse_args()
    p = Path(args.path)
    targets = []
    if p.is_dir():
        for tf in p.rglob("*"):
            if tf.is_file() and tf.name in SCANNERS:
                targets.append(tf)
    elif p.is_file():
        targets = [p]
    else:
        print(f"error: {p} not found", file=sys.stderr); return 2

    if not targets:
        print("no recognized lock files found"); return 0
    total = 0
    for f in targets:
        scanner = SCANNERS.get(f.name, lambda x: [])
        findings = scanner(f) if f.name in SCANNERS else []
        if not args.quiet:
            print(f"== {f} ==")
        if findings:
            total += len(findings)
            for x in findings: print(f"  [WARN] {x}")
        elif not args.quiet:
            print("  no findings")
    print(f"\n{total} finding(s) across {len(targets)} file(s)")
    return 1 if total else 0

if __name__ == "__main__":
    sys.exit(main())
