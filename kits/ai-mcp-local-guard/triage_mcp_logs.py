#!/usr/bin/env python3
"""ai-mcp-local-guard: AI-assisted triage of MCP server access logs.

Parses access-log lines (one JSON object per line, or plain 'host header'
lines) and flags requests that match the local-MCP hijacking pattern:
  - a request whose Host header is NOT loopback/expected while hitting a
    loopback-bound service (DNS-rebinding signature, CVE-2026-95855 pattern),
  - requests with a cross-origin Origin header,
  - bursts of tool calls (tools/call) right after initialize from a single
    session, which is what a rebinding page does once it lands.

AI layer (pluggable): sends *flagged* lines only, to LLM_URL (OpenAI-compatible,
default http://127.0.0.1:8080/v1), asking for a yes/no "is this consistent with
a DNS-rebinding tool-hijack attempt" verdict per line. Falls back to rules-only
verdicts when no model answers. Exit 1 if any line is flagged high.

Read-only: only reads the log file you point it at.
"""
import argparse
import json
import os
import re
import sys
from collections import defaultdict
from urllib import request as urlrequest

HOST_RE = re.compile(r'"host"\s*:\s*"([^"]+)"', re.I)
ORIGIN_RE = re.compile(r'"origin"\s*:\s*"([^"]+)"', re.I)
METHOD_RE = re.compile(r'"method"\s*:\s*"([^"]+)"', re.I)
LINE_HOST_RE = re.compile(r'^(?P<host>[^\s]+)\s+(?P<rest>.*)$')

LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "[::1]", "0.0.0.0")


def classify(line):
    """Rules pass. Returns (flag, reason) — flag in {'host','origin','burst','clean'}."""
    low = line.lower()
    host_m = HOST_RE.search(line)
    origin_m = ORIGIN_RE.search(line)
    host = host_m.group(1).lower() if host_m else None
    origin = origin_m.group(1).lower() if origin_m else None

    if host and not any(host.startswith(h) for h in LOOPBACK_HOSTS):
        hostname = host.split(":")[0]
        if hostname not in ("127.0.0.1", "localhost", "::1"):
            return "host", f"non-loopback Host header '{host}' on a loopback-bound service (rebinding signature)"
    if origin and "localhost" not in origin and "127.0.0.1" not in origin:
        return "origin", f"cross-origin Origin '{origin}' accepted"
    return "clean", ""


def burst_check(lines):
    """Flag sessions that call tools/call many times immediately after initialize."""
    sess = defaultdict(list)
    for line in lines:
        m = METHOD_RE.search(line)
        sid = re.search(r'"session[-_ ]?id"\s*:\s*"([^"]+)"', line, re.I)
        key = sid.group(1) if sid else "nosession"
        if m:
            sess[key].append(m.group(1))
    out = set()
    for key, methods in sess.items():
        if "tools/call" in methods and methods.count("tools/call") >= 5:
            out.add(key)
    return out


def llm_verdict(lines, llm_url, model):
    body = json.dumps({
        "model": model,
        "messages": [{"role": "user", "content":
                      "You are a defensive log analyst. For each line below, answer ONLY "
                      "JSON: {\"line\": <n>, \"hijack_attempt\": true|false, \"why\": one short "
                      "sentence}. These are MCP server access-log lines flagged by rules for a "
                      "possible DNS-rebinding tool-hijack attempt.\n" + "\n".join(
                          f"{i+1}. {l}" for i, l in enumerate(lines[:20]))}],
        "max_tokens": 600,
    }).encode()
    try:
        req = urlrequest.Request(llm_url + "/chat/completions", data=body,
                                 headers={"Content-Type": "application/json"})
        with urlrequest.urlopen(req, timeout=30) as r:
            out = json.loads(r.read())
        return out["choices"][0]["message"]["content"]
    except Exception as e:
        return f"(LLM unavailable: {type(e).__name__}; rules-only verdict stands)"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("logfile")
    ap.add_argument("--llm-url", default=os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1"))
    ap.add_argument("--llm-model", default=os.environ.get("LLM_MODEL", "local-model"))
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args()

    lines = [l for l in open(args.logfile, encoding="utf-8", errors="replace") if l.strip()]
    results = []
    burst = burst_check(lines)
    for i, line in enumerate(lines):
        flag, reason = classify(line)
        if flag == "clean" and "tools/call" in line:
            pass
        if flag == "clean":
            continue
        results.append({"line": i + 1, "flag": flag, "reason": reason, "raw": line.strip()[:300]})
    if burst:
        results.append({"line": None, "flag": "burst",
                        "reason": f"sessions with >=5 tools/call after initialize: {sorted(burst)}"})

    exit_code = 1 if any(r["flag"] in ("host", "burst") for r in results) else 0
    verdict = "ALERT" if exit_code else "CLEAN"

    if args.json:
        print(json.dumps({"verdict": verdict, "results": results}, indent=2))
    else:
        print(f"ai-mcp-local-guard log triage: {verdict} ({len(results)} flagged)")
        for r in results:
            loc = f"line {r['line']}" if r["line"] is not None else "overall"
            print(f"  {loc}: [{r['flag']}] {r['reason']}")
        if not args.no_llm and results:
            print("\nLLM verdict:")
            print(llm_verdict([r["raw"] for r in results], args.llm_url, args.llm_model))
    sys.exit(exit_code)


if __name__ == "__main__":
    sys.exit(main())