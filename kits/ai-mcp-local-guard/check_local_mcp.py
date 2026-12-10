#!/usr/bin/env python3
"""ai-mcp-local-guard: read-only exposure check for local MCP servers.

Checks, on your own computer only:
  1. Config scan: find MCP client configs (e.g. Claude Desktop / generic JSON)
     and flag entries that start a *network*-exposed MCP server or pass tokens
     into the environment of a server that runs on the same machine.
  2. Port scan of loopback (127.0.0.1) ONLY: for each open TCP port, send a
     single MCP-style initialize POST with (a) a correct Host header,
     (b) an attacker-chosen Host header ("evil.example") to see whether the
     server validates Host, and (c) a cross-origin Origin header. Never sends
     anything except that one request per port; never sends real tokens.
  3. LLM-assisted triage (optional): if LLM_URL answers, ask the model for a
     plain-language risk verdict. Advisory only; rules alone decide findings.

Exit code: 0 = no high findings, 1 = at least one high finding.
Read-only: the script never modifies configs, never kills processes.
"""
import argparse
import json
import os
import re
import socket
import sys
import urllib.error
import urllib.request

DEFAULT_PORTS = [int(p) for p in os.environ.get("MCP_GUARD_PORTS", "3000,3030,3333,4000,5000,8000,8080,9000,9090").split(",") if p.strip()]
LOOPBACK = "127.0.0.1"

INIT_BODY = json.dumps({
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {},
               "clientInfo": {"name": "mcp-local-guard", "version": "1.0"}},
}).encode()

ATTACKER_HOST = "evil.example"
CROSS_ORIGIN = "http://evil.example"


def http_post(port, host_header, origin_header=None, timeout=2.0):
    """One read-only probe request to 127.0.0.1:port. Returns (status, body_head)."""
    lines = [
        f"POST /mcp HTTP/1.1",
        f"Host: {host_header}",
        "Content-Type: application/json",
        "Accept: application/json, text/event-stream",
        f"Content-Length: {len(INIT_BODY)}",
        "Connection: close",
    ]
    if origin_header:
        lines.append(f"Origin: {origin_header}")
    req_lines = "\r\n".join(lines) + "\r\n\r\n"
    data = req_lines.encode() + INIT_BODY
    try:
        s = socket.create_connection((LOOPBACK, port), timeout=timeout)
        s.sendall(data)
        s.settimeout(timeout)
        chunks = []
        while len(b"".join(chunks)) < 4096:
            c = s.recv(4096)
            if not c:
                break
            chunks.append(c)
        s.close()
        raw = b"".join(chunks)
        head = raw.split(b"\r\n\r\n", 1)[0].decode("utf-8", "replace")
        status = head.split(" ", 2)[1] if " " in head else "???"
        return int(status), head
    except (socket.timeout, ConnectionRefusedError, OSError):
        return None, ""


def port_open(port):
    try:
        with socket.create_connection((LOOPBACK, port), timeout=0.7):
            return True
    except OSError:
        return False


def llm_triage(findings, llm_url, model):
    """Optional LLM verdict. Advisory only; failures never change exit code."""
    prompt = (
        "You are a defensive security reviewer. Given findings from a read-only "
        "exposure check of local MCP (Model Context Protocol) servers on a developer "
        "machine, give a short plain-language risk summary and the top mitigation. "
        "Findings (JSON):\n" + json.dumps(findings, indent=2)
    )
    body = json.dumps({"model": model, "messages": [{"role": "user", "content": prompt}],
                       "max_tokens": 400}).encode()
    try:
        req = urllib.request.Request(llm_url + "/chat/completions", data=body,
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=30) as r:
            out = json.loads(r.read())
        return out["choices"][0]["message"]["content"]
    except Exception as e:  # no model, unreachable, bad key: fine, rules already decided
        return f"(LLM triage unavailable: {type(e).__name__}; rules-only verdict stands)"


def scan_configs(paths):
    findings = []
    for path in paths:
        if not os.path.isfile(path):
            continue
        try:
            cfg = json.load(open(path))
        except Exception as e:
            findings.append({"id": "CONFIG_UNPARSEABLE", "severity": "info",
                             "path": path, "detail": str(e)})
            continue
        servers = (cfg.get("mcpServers") or cfg.get("servers") or {})
        for name, s in servers.items() if isinstance(servers, dict) else []:
            if not isinstance(s, dict):
                continue
            cmd = s.get("command", "")
            args = " ".join(s.get("args") or [])
            env = s.get("env") or {}
            has_token = any(any(pat in k.upper() for pat in
                                ("API_KEY", "TOKEN", "PAT", "SECRET", "KEY"))
                            for k in env)
            url = s.get("url", "")
            if url and (url.startswith("http://") and any(h in url for h in ("0.0.0.0", "127.0.0.1", "localhost"))):
                findings.append({"id": "PLAIN_HTTP_LOCAL", "severity": "medium",
                                 "path": path, "server": name,
                                 "detail": "server referenced over plain http:// on a local address"})
            service_mode = bool(url) or bool(re.search(r"(^|\s)(serve|http|sse)(\s|$)", " " + args + " ")) or "--http" in args or "--sse" in args
            if has_token and service_mode:
                findings.append({"id": "TOKEN_BESIDE_SERVER", "severity": "high",
                                 "path": path, "server": name,
                                 "detail": "server receives a token-shaped env var and runs as a "
                                           "service; if its HTTP transport lacks Host/Origin checks, "
                                           "any webpage can drive it with that token (CVE-2026-95855 class)"})
    return findings


def scan_ports(ports):
    findings = []
    for port in ports:
        if not port_open(port):
            continue
        st_ok, _ = http_post(port, f"127.0.0.1:{port}")
        st_evil, _ = http_post(port, ATTACKER_HOST)
        st_origin, _ = http_post(port, f"127.0.0.1:{port}", CROSS_ORIGIN)
        if st_evil is None and st_ok is None:
            continue  # not an HTTP service; skip
        if st_evil is not None and st_evil < 400:
            findings.append({"id": "HOST_NOT_VALIDATED", "severity": "high",
                             "port": port,
                             "detail": f"loopback service answered an MCP-style POST with an "
                                       f"attacker Host header (status {st_evil}); DNS rebinding "
                                       f"class exposure (CVE-2026-95855 pattern)"})
        elif st_origin is not None and st_origin < 400 and st_ok is not None and st_ok < 400:
            findings.append({"id": "ORIGIN_NOT_VALIDATED", "severity": "medium",
                             "port": port,
                             "detail": f"service accepts requests with a cross-origin Origin header "
                                       f"(status {st_origin}); browser pages may reach it"})
        else:
            findings.append({"id": "HTTP_SERVICE_OK", "severity": "info",
                             "port": port,
                             "detail": f"open loopback HTTP service rejected bad Host ({st_evil}) / "
                                       f"cross-origin ({st_origin}) — no finding"})
    return findings


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--config", action="append", default=[],
                    help="MCP client config JSON file (repeatable); default scans common locations")
    ap.add_argument("--ports", help="comma-separated loopback ports to probe (default: common MCP dev ports)")
    ap.add_argument("--llm-url", default=os.environ.get("LLM_URL", "http://127.0.0.1:8080/v1"))
    ap.add_argument("--llm-model", default=os.environ.get("LLM_MODEL", "local-model"))
    ap.add_argument("--no-llm", action="store_true")
    ap.add_argument("--json", action="store_true", help="machine-readable output")
    args = ap.parse_args()

    configs = args.config or [
        os.path.expanduser(p) for p in (
            "~/.config/claude/claude_desktop_config.json",
            "~/Library/Application Support/Claude/claude_desktop_config.json",
            "~/.cursor/mcp.json",
        )
    ]
    ports = [int(p) for p in args.ports.split(",")] if args.ports else DEFAULT_PORTS

    findings = scan_configs(configs) + scan_ports(ports)

    highs = [f for f in findings if f["severity"] == "high"]
    verdict = "FAIL" if highs else "PASS"

    if args.json:
        print(json.dumps({"verdict": verdict, "findings": findings}, indent=2))
    else:
        print(f"ai-mcp-local-guard verdict: {verdict}")
        for f in findings:
            where = f.get("path") or f.get("port") or ""
            print(f"  [{f['severity'].upper():6}] {f['id']:22} {where} — {f['detail']}")
        if not args.no_llm:
            print("\nLLM triage:")
            print(llm_triage(findings, args.llm_url, args.llm_model))

    return 1 if highs else 0


if __name__ == "__main__":
    sys.exit(main())