#!/usr/bin/env python3
"""Verify the PLUGGABLE AI path against a throwaway mock OpenAI-compatible server.

Spins up a stdlib http.server that returns a JSON verdict, points LLM_URL at it,
and asserts the guard uses the model and merges verdicts (fail-closed: takes the
more severe of rule vs model). Cleans the server thread on exit. Self-contained;
no external packages, no real network.
"""
import os
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

LAST_BODY = {}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        LAST_BODY["req"] = json.loads(self.rfile.read(n).decode())
        # Mock model says MALICIOUS (to test that a harsher model verdict wins)
        reply = {"choices": [{"message": {"content":
                 '{"verdict": "MALICIOUS", "reason": "mock: agent impersonation"}'}}]}
        payload = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *a):
        pass


def main():
    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    os.environ["LLM_URL"] = f"http://127.0.0.1:{port}/v1"
    os.environ["LLM_MODEL"] = "mock-guard"
    os.environ["GUARD_TIMEOUT"] = "3"

    import identity_guard as ig
    ig.LLM_URL = os.environ["LLM_URL"]
    ig.LLM_MODEL = os.environ["LLM_MODEL"]

    prof = ig.load_profile(os.path.join(HERE, "samples", "impersonating-agent.json"))
    res = ig.triage(prof)

    srv.shutdown()

    checks = []
    checks.append(("model was used", res["model_used"] is True))
    checks.append(("model verdict returned", res["model_verdict"] == "MALICIOUS"))
    checks.append(("final verdict MALICIOUS", res["verdict"] == "MALICIOUS"))
    checks.append(("request carried a chat/completions payload",
                   "messages" in LAST_BODY.get("req", {})))

    ok = True
    for label, passed in checks:
        print(f"[{'PASS' if passed else 'FAIL'}] {label}")
        ok = ok and passed
    print("\npluggable-AI path:", "OK" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
