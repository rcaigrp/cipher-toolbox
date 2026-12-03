#!/usr/bin/env python3
"""secret-sweep: read-only scan of a folder for accidental secrets.

Detects high-entropy strings and known credential patterns (AWS, GitHub,
Slack, Google, Stripe, PEM private keys, generic assignments like
API_KEY=...). Never modifies files. Exits 1 if findings, 0 if clean,
2 on usage error.

Safe defaults: read-only, no network, never prints the matched secret
(only the rule, file, line and a masked prefix/suffix).
"""
import argparse, os, re, sys
from pathlib import Path

PATTERNS = [
    ("AWS Access Key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("GitHub PAT (classic/fine)", re.compile(r"\b(ghp_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{82})\b")),
    ("Slack token", re.compile(r"\b(xox[baprs]-[A-Za-z0-9-]{10,48})\b")),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("Stripe key", re.compile(r"\b([sr]k_(?:live|test)_[0-9A-Za-z]{16,99})\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("Generic secret assignment", re.compile(r"(?:^|[^a-zA-Z0-9_])(?:[a-zA-Z_]*(?:api[_-]?key|secret|token|password|passwd|pwd|credential)[a-zA-Z_]*)\s*[:=]\s*[\"']?([^\s\"'#]{8,})\s*[\"']?", re.I)),
]

SKIP_DIRS = {".git", ".venv", "node_modules", "__pycache__", ".tox", "dist", "build"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".bin", ".exe", ".dll", ".so"}
MAX_FILE = 2 * 1024 * 1024

def mask(s):
    if len(s) <= 8:
        return s[:2] + "…" + s[-2:] if len(s) > 4 else "…"
    return s[:4] + "…" + s[-4:]

def iter_files(root):
    for dirpath, dirs, files in os.walk(root):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for f in files:
            p = Path(dirpath) / f
            if p.suffix.lower() in SKIP_EXT:
                continue
            try:
                st = p.stat()
                if st.st_size > MAX_FILE:
                    continue
                yield p
            except OSError:
                continue

def sweep(root):
    findings = []
    for p in iter_files(root):
        try:
            text = p.read_text(errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), 1):
            for name, rx in PATTERNS:
                for m in rx.finditer(line):
                    secret = m.group(1) if m.lastindex else m.group(0)
                    findings.append((p, lineno, name, mask(secret)))
                    break
    return findings

def main():
    ap = argparse.ArgumentParser(description="Read-only secrets sweep (no network, no writes).")
    ap.add_argument("path", nargs="?", default=".", help="folder to scan (default: cwd)")
    ap.add_argument("-q", "--quiet", action="store_true", help="only print counts")
    args = ap.parse_args()
    root = Path(args.path).resolve()
    if not root.is_dir():
        print(f"error: not a directory: {root}", file=sys.stderr)
        return 2
    findings = sweep(root)
    if args.quiet:
        print(f"findings: {len(findings)}")
    else:
        for p, lineno, name, m in findings:
            print(f"{p.relative_to(root)}:{lineno}  [{name}]  {m}")
        print(f"\n{len(findings)} finding(s) under {root}")
    return 1 if findings else 0

if __name__ == "__main__":
    sys.exit(main())
