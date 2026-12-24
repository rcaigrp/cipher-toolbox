#!/usr/bin/env python3
"""Throwaway mock OpenAI-compatible server to verify the LLM path end-to-end.

Not part of the kit's shipped tooling - used once to prove that
inspect_artifact.py's --llm review works against a real HTTP endpoint.
"""
import json
from http.server import BaseHTTPRequestHandler, HTTPServer


class H(BaseHTTPRequestHandler):
    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0))
        body = json.loads(self.rfile.read(n))
        user_msg = body["messages"][0]["content"]
        print("SERVER got prompt for artifact:",
              json.loads(user_msg)["artifact"]["name"])
        reply = json.dumps({
            "verdict": "malicious",
            "confidence": 0.9,
            "reasoning": "Internal metadata URL plus dunder tensor keys "
                         "indicate an ingestion-pipeline probe.",
        })
        out = {"choices": [{"message": {"content": reply}}]}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8080), H).serve_forever()