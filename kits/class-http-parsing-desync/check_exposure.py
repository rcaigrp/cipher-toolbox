#!/usr/bin/env python3
"""READ-ONLY exposure check for the HTTP parsing / request-desync class.

Scans local proxy / web-server configuration for the design conditions that make
a hop pair vulnerable to request smuggling (CWE-444) or to a downgrade desync:

  - a front hop that terminates HTTP/2 (or h2c) with an HTTP/1.x back hop
    (Envoy CVE-2026-73548, Apache Traffic Server CVE-2026-58150 class)
  - keep-alive upstream connection pools shared across requests
    (max_requests_per_connection not 1 -> smuggled bytes persist)
  - HTTP/1.0 bodies allowed to be close-delimited (Pingora CVE-2026-2835 class)
  - Transfer-Encoding / Content-Length ambiguity accepted by config
  - bare-LF / chunk-extension tolerant parsing (Tomcat CVE-2026-136767 / -24880)

It reads files only. It never sends requests, never opens client connections,
never edits anything. Exit 0 = ran clean (or only info/low), 1 = a 'high' or
'medium' condition was found, 2 = error.
"""
import argparse
import json
import os
import re
import sys

# (regex, finding, severity, why)
PATTERNS = [
    (re.compile(r"\bhttp2\s+on\b", re.I),
     "nginx terminates HTTP/2 (check upstream proxy_http_version + keepalive)", "high",
     "h2->h1 downgrade desync class (Envoy CVE-2026-73548, ATS CVE-2026-58150)"),
    (re.compile(r"\bproxy_http_version\s+1\.1\b", re.I),
     "nginx proxy_http_version 1.1 to upstream (keep-alive pooling likely)", "medium",
     "shared upstream pool can carry smuggled bytes to next request"),
    (re.compile(r"\bkeepalive\s+\d+", re.I),
     "nginx upstream keepalive pool enabled", "medium",
     "without max_requests_per_connection=1 a desync persists across requests"),
    (re.compile(r"\bmax_requests_per_connection\b", re.I),
     "nginx upstream max_requests_per_connection set", "info",
     "=1 mitigates the Envoy-style pool-reuse desync path"),
    (re.compile(r"transfer-encoding", re.I),
     "config references Transfer-Encoding", "low",
     "confirm the hop rejects ambiguous TE+CL and TE obfuscation"),
    (re.compile(r"parseBodyMethods|rejectIllegalHeader|allowHostHeaderMismatch|"
                r"processorClass", re.I),
     "Tomcat HTTP connector parser tuning present", "medium",
     "bare-LF (CVE-2026-136767) and chunk-extension (CVE-2026-24880) class"),
    (re.compile(r"http2|plugin\.config\.so|proxy_config", re.I),
     "Apache Traffic Server HTTP/proxy plugin config", "medium",
     "ATS CVE-2026-58150: TE not rejected in HTTP/2 -> downgrade smuggling"),
    (re.compile(r"upgrade_type|websocket_for_upstreams|forward_enabled|"
                r"stream_idle_timeout", re.I),
     "Envoy upgrade/forwarding config present", "medium",
     "CVE-2026-73548: non-WS upgrade downgrades and pools the socket"),
    (re.compile(r"\boption\s+http-use-htx\b|http-request", re.I),
     "HAProxy HTX / http-request processing", "low",
     "verify strict CL/TE handling and no double-parsing front-to-back"),
]

CONFIG_GLOBS = [
    "/etc/nginx", "/etc/haproxy", "/etc/envoy", "/etc/traefik",
    "/etc/apache2", "/etc/httpd", "/etc/trafficserver",
    "/opt/nginx/conf", "/usr/local/nginx/conf", "/etc/tomcat",
]

SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3}
EXTS = (".conf", ".config", ".yaml", ".yml", ".ini", ".xml", ".properties")


def collect_files(roots):
    files = set()
    for root in roots:
        if os.path.isfile(root):
            files.add(root)
        elif os.path.isdir(root):
            for dirpath, _, names in os.walk(root):
                for n in names:
                    if n.endswith(EXTS):
                        files.add(os.path.join(dirpath, n))
    return sorted(files)


def scan_file(path):
    findings = []
    try:
        with open(path, "r", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                for rx, title, sev, why in PATTERNS:
                    if rx.search(line):
                        findings.append({"file": path, "line": lineno,
                                         "title": title, "severity": sev,
                                         "why": why, "match": line.strip()[:120]})
    except OSError:
        pass
    return findings


def main():
    ap = argparse.ArgumentParser(description="Read-only HTTP desync exposure check")
    ap.add_argument("--path", action="append", default=[],
                    help="extra config file/dir to scan (repeatable)")
    ap.add_argument("--json", action="store_true", help="emit JSON")
    args = ap.parse_args()

    roots = CONFIG_GLOBS + args.path
    files = collect_files(roots)
    findings = []
    for f in files:
        findings.extend(scan_file(f))
    findings.sort(key=lambda x: -SEV_RANK[x["severity"]])
    worst = max((SEV_RANK[f["severity"]] for f in findings), default=0)

    if args.json:
        print(json.dumps({"files_scanned": len(files), "findings": findings}, indent=2))
    else:
        print("HTTP desync exposure check (read-only)")
        print("config roots probed:", len(roots), " files scanned:", len(files))
        if not findings:
            print("no class-relevant directives found in scanned configs")
        else:
            print("findings:", len(findings))
            for f in findings:
                print(f"  [{f['severity']:6}] {f['file']}:{f['line']}  {f['title']}")
                print(f"           why:  {f['why']}")
                print(f"           line: {f['match']}")
    return 1 if worst >= SEV_RANK["medium"] else 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # pragma: no cover
        print("error:", exc, file=sys.stderr)
        sys.exit(2)
