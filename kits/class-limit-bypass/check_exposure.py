#!/usr/bin/env python3
"""check_exposure.py — READ-ONLY exposure check for the resource-limit-bypass class.

Scans a directory tree for code paths that decompress, extract archives, or parse
untrusted documents WITHOUT an obvious size/depth/ratio/count budget. It reports
candidate call sites and, when it can, checks whether the enclosing function/file
mentions a known guard (limit, maxsize, max_depth, ratio, nfiles, quota...).

It NEVER runs, parses or sends any of the scanned code. It only reads and greps.
No network. No writes outside stdout. Exit codes: 0 = no findings, 1 = findings,
2 = usage error.

Usage:
  check_exposure.py <dir> [--json] [--verbose]

Example:
  check_exposure.py ~/projects/myservice
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

# Candidate call sites: (regex, description, guard regexes that would make it "covered")
PATTERNS = [
    (
        re.compile(r"\b(?:zipfile|tarfile|shutil)\s*\.\s*(?:ZipFile|open|extractall|untar)|"
                   r"\bZipFile\s*\(|\bTarFile\s*\(|\bzipfile\.ZipFile\b|"
                   r"\.extractall\s*\(|\btarfile\.open\b"),
        "archive extraction",
        re.compile(r"max_?(?:size|depth|ratio|files|members|nfiles)|limit|budget|quota|"
                   r"MAX_SIZE|MAX_DEPTH|MAX_FILES|MAX_MEMBERS|getinfo|size_info"),
    ),
    (
        re.compile(r"\b(?:gzip|bz2|lzma|zlib|brotli|deflate|inflate|decompress)\w*\s*"
                   r"\(|\bGzipFile\s*\(|\bZlibDecoder\b|\bbrotliz(?:e|li)\b|"
                   r"DecompressionStream|pako\.inflate"),
        "decompression call",
        re.compile(r"max_?(?:size|length|ratio|output)|limit|MAX_|quota|wbits|chunk|"
                   r"MAXSIZE|MAX_OUTPUT"),
    ),
    (
        re.compile(r"\b(?:tika|Tesseract|ocr|pdf2image|libreoffice|soffice|"
                   r"ffmpeg|imagemagick|convert|pdftotext)\b", re.IGNORECASE),
        "document/media conversion",
        re.compile(r"timeout|--limit|MAX_|limit|max_?size|maxmemory|ulimit|"
                   r"sandbox|quota|--max-|resource\.setrlimit"),
    ),
    (
        re.compile(r"Content-Length|transfer-encoding|client_max_body_size|"
                   r"maxRequestSize|maxBodySize|max_body|MaxBytesReader|"
                   r"RequestBodyLimit|bodyLimit"),
        "request-size limit config (check it covers chunked too)",
        re.compile(r"chunked|chunk|Content-Length", re.IGNORECASE),
    ),
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".mypy_cache",
             "dist", "build", ".tox", "vendor"}
EXTS = {".py", ".js", ".ts", ".go", ".java", ".rb", ".php", ".rs", ".c", ".cc",
        ".cpp", ".h", ".cs", ".kt", ".scala", ".lua"}
MAX_FILE_BYTES = 2 * 1024 * 1024


def scan(root: Path):
    findings = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in EXTS:
            continue
        if any(p in SKIP_DIRS or p.startswith(".") for p in path.parts):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()
        for rx, kind, guard in PATTERNS:
            for i, line in enumerate(lines, 1):
                if rx.search(line):
                    # look for a guard within a window around the hit (10 lines each way)
                    lo, hi = max(0, i - 11), min(len(lines), i + 10)
                    window = "\n".join(lines[lo:hi])
                    covered = bool(guard.search(window))
                    findings.append({
                        "file": str(path.relative_to(root)),
                        "line": i,
                        "kind": kind,
                        "guard_found_nearby": covered,
                        "code": line.strip()[:160],
                    })
    return findings


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("directory", help="directory tree to scan (read-only)")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    ap.add_argument("--verbose", action="store_true", help="also list covered call sites")
    args = ap.parse_args()

    root = Path(args.directory)
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 2

    findings = scan(root)
    unguarded = [f for f in findings if not f["guard_found_nearby"]]

    if args.json:
        print(json.dumps({"scanned": str(root), "total": len(findings),
                          "unguarded": len(unguarded), "findings": findings}, indent=2))
    else:
        print(f"Scanned: {root}")
        print(f"Candidate call sites: {len(findings)}  |  no guard nearby: {len(unguarded)}")
        show = findings if args.verbose else unguarded
        if not show:
            print("OK: every candidate call site has a limit/guard keyword nearby "
                  "(static check only — review manually).")
        for f in show:
            tag = "GUARDED?" if f["guard_found_nearby"] else "NO GUARD"
            print(f"  [{tag}] {f['file']}:{f['line']} ({f['kind']})")
            print(f"      {f['code']}")
        if unguarded:
            print("\nReview the 'NO GUARD' sites: confirm an actual size/depth/ratio/"
                  "file-count budget is enforced on every entry point that reaches them.")

    return 1 if unguarded else 0


if __name__ == "__main__":
    sys.exit(main())
