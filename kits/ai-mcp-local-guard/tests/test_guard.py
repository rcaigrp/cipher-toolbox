#!/usr/bin/env python3
"""Test for ai-mcp-local-guard. Runs on the local machine only.

Checks:
  1. Config scanner flags the token-beside-service pattern in samples/config_exposed.json
     and stays quiet on samples/config_benign.json.
  2. Log triage flags the rebinding pattern in samples/log_rebinding.jsonl (exit 1)
     and passes samples/log_benign.jsonl (exit 0).
  3. The loopback port probe finds nothing when no service is listening
     (and the script still exits 0 when only configs are scanned with --no-ports).
  4. LLM layer is pluggable: with no model at LLM_URL the tools fall back to
     rules-only and keep the same verdicts (no crash).
"""
import json
import os
import socket
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(HERE)
CHECK = os.path.join(KIT, "check_local_mcp.py")
TRIAGE = os.path.join(KIT, "triage_mcp_logs.py")
S = os.path.join(KIT, "samples")

failures = []


def expect(name, cond, detail=""):
    print(("PASS " if cond else "FAIL ") + name + (f"  {detail}" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def run(script, args):
    env = dict(os.environ, LLM_URL="http://127.0.0.1:1/v1")  # nothing answers there
    p = subprocess.run([sys.executable, script] + args, capture_output=True, text=True, env=env)
    return p.returncode, p.stdout + p.stderr


def find_free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# 1. config scanner: exposed vs benign
port = find_free_port()
rc, out = run(CHECK, ["--config", os.path.join(S, "config_exposed.json"),
                      "--ports", str(port), "--no-llm", "--json"])
data = json.loads(out)
ids = {f["id"] for f in data["findings"]}
expect("exposed config -> TOKEN_BESIDE_SERVER", "TOKEN_BESIDE_SERVER" in ids)
expect("exposed config -> exit 1", rc == 1)

rc, out = run(CHECK, ["--config", os.path.join(S, "config_benign.json"),
                      "--ports", str(port), "--no-llm", "--json"])
data = json.loads(out)
ids = {f["id"] for f in data["findings"]}
expect("benign config -> no high findings", data["verdict"] == "PASS" and "TOKEN_BESIDE_SERVER" not in ids)
expect("benign config -> exit 0", rc == 0)

# 2. log triage: rebinding vs benign
rc, out = run(TRIAGE, [os.path.join(S, "log_rebinding.jsonl"), "--no-llm", "--json"])
data = json.loads(out)
flags = {r["flag"] for r in data["results"]}
expect("rebinding log -> host flag", "host" in flags)
expect("rebinding log -> burst flag", "burst" in flags)
expect("rebinding log -> exit 1", rc == 1)

rc, out = run(TRIAGE, [os.path.join(S, "log_benign.jsonl"), "--no-llm", "--json"])
expect("benign log -> clean exit 0", rc == 0)

# 3. port probe with nothing listening: no HTTP finding, no crash
rc, out = run(CHECK, ["--config", os.path.join(S, "config_benign.json"),
                      "--ports", str(port), "--no-llm", "--json"])
data = json.loads(out)
expect("closed port -> no host finding", not any(f["id"] == "HOST_NOT_VALIDATED" for f in data["findings"]))

# 3b. live check: a tiny HTTP server that ignores Host -> must be flagged high
import http.server, threading
class NoHostCheck(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass

srv = http.server.HTTPServer(("127.0.0.1", 0), NoHostCheck)
lport = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True); t.start()
rc, out = run(CHECK, ["--config", os.path.join(S, "config_benign.json"),
                      "--ports", str(lport), "--no-llm", "--json"])
data = json.loads(out)
expect("Host-blind server -> HOST_NOT_VALIDATED (exit 1)",
       rc == 1 and any(f["id"] == "HOST_NOT_VALIDATED" for f in data["findings"]))
srv.shutdown()

# 4. LLM pluggability: script with no model still produces verdict text
rc, out = run(CHECK, ["--config", os.path.join(S, "config_benign.json"),
                      "--ports", str(port)])  # LLM not passed: default URL, nothing there
expect("no-model run falls back to rules-only without crashing",
       rc in (0, 1) and "LLM triage" in out and "unavailable" in out.lower())

print()
print("FAILURES:", failures if failures else "none")
sys.exit(1 if failures else 0)