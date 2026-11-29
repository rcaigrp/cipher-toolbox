#!/usr/bin/env python3
"""log-hunt: hunt common log formats for exploitation patterns.

Read-only. Scans log files (or stdin) for signature patterns associated with
exploitation attempts: brute force / auth failures, path traversal, SQLi,
command injection, XSS, suspicious UA / scanner probes, and CVE-ish keywords.
"""
import argparse, re, sys, json, collections
from pathlib import Path

PATTERNS = {
    "auth_failure":     re.compile(r"(failed|failure|invalid|denied|authentication error|password incorrect)", re.I),
    "brute_force_marker": re.compile(r"(burst|attack|brute|repeated|multiple failed|too many)", re.I),
    "path_traversal":   re.compile(r"(\.\./|\.\.\\|/etc/passwd|/etc/shadow|\.\.%2e|%2e%2e)", re.I),
    "sqli":             re.compile(r"(union\s+select|or\s+1\s*=\s*1|'\s*or\s*'|drop\s+table|sleep\s*\(|benchmark\s*\()", re.I),
    "cmd_injection":    re.compile(r"(;\s*(cat|ls|id|whoami|sh|bash|nc|curl|wget)|\|\s*(cat|ls|sh|bash|nc)|\$\(|`[^`]+`)", re.I),
    "xss":              re.compile(r"(<script|javascript:|onerror\s*=|onload\s*=)", re.I),
    "scanner_probe":    re.compile(r"(nikto|sqlmap|nmap|masscan|zgrab|wpscan|nuclei|dirbuster|scanner|/\.env|/wp-admin|/admin/login)", re.I),
    "web_4xx_5xx":      re.compile(r"\b(4\d\d|5\d\d)\b"),
    "suspicious_ua":    re.compile(r"(sqlmap|nikto|nmap|masscan|python-requests|curl/|wget/|go-http-client|libwww)", re.I),
}

def scan_line(line, patterns):
    hits = [name for name, rx in patterns.items() if rx.search(line)]
    return hits

def main():
    ap = argparse.ArgumentParser(description="Hunt exploitation patterns in log files (read-only).")
    ap.add_argument("paths", nargs="+", help="log files (or '-' for stdin)")
    ap.add_argument("--json", action="store_true", help="emit JSON summary")
    ap.add_argument("--max-hits", type=int, default=5, help="sample lines per pattern (default 5)")
    args = ap.parse_args()
    counts = collections.Counter()
    samples = collections.defaultdict(list)
    total_lines = 0
    streams = []
    if args.paths == ["-"]:
        streams = [("<stdin>", sys.stdin)]
    else:
        for p in args.paths:
            streams.append((p, open(p, "r", errors="replace")))
    for name, stream in streams:
        try:
            for line in stream:
                total_lines += 1
                hits = scan_line(line, PATTERNS)
                if hits:
                    for h in hits:
                        counts[h] += 1
                        if len(samples[h]) < args.max_hits:
                            samples[h].append({"file": name, "line": line.strip()[:200]})
        finally:
            if name != "<stdin>":
                stream.close()
    if args.json:
        print(json.dumps({"total_lines": total_lines, "counts": dict(counts),
                          "samples": {k: v for k, v in samples.items()}}, indent=2))
    else:
        print(f"scanned {total_lines} lines")
        for name, n in counts.most_common():
            print(f"  {name}: {n}")
            for s in samples[name]:
                print(f"    [{s['file']}] {s['line']}")

if __name__ == "__main__":
    main()
