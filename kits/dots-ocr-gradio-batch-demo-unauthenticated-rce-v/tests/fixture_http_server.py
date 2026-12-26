#!/usr/bin/env python3
"""fixture_http_server.py — LOCALHOST-ONLY test fixture for the kit's Suricata rules.

Defensive test tooling. It starts a throwaway HTTP server bound to 127.0.0.1
only, answers a handful of requests with fixed, inert strings, then exits.
It listens on no other interface, sends nothing outbound, and serves no code.

Used by tests/test_rules_e2e.sh to check that
detection/suricata/cve-2026-160205.rules actually MATCH traffic (not merely
parse). Traffic is loopback, so $HOME_NET must include 127.0.0.1/8 in the
test config; this fixture never leaves the machine.

Usage: python3 tests/fixture_http_server.py PORT [--bind ADDRESS]

Defaults to 127.0.0.1 so it never touches the network. --bind only exists so
the rule test can drive the same conversation over a NON-loopback local
address: Suricata's $EXTERNAL_NET -> $HOME_NET rules cannot match traffic
whose source and destination are both loopback, so a loopback-only capture
would silently under-test them. Pass this machine's own address, nothing else.
"""
from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


# Request -> (status, content-type, body). Fixed strings, never user input.
ROUTES = {
    # sid 20260205: POST /run/<fn> with introspection markers in the body
    "/run/advanced_script": (
        200,
        "application/json",
        '{"data":["__class__","__globals__"],"fn":"run"}',
    ),
    # sid 20260206: POST /queue/join, same markers plus __builtins__
    "/queue/join": (
        200,
        "application/json",
        '{"data":["__class__","__globals__","__builtins__"],"fn":"run"}',
    ),
    # sid 20260208: Gradio config fetch
    "/config": (200, "application/json", '{"version":"4.44.0","mode":"blocks"}'),
    # sid 20260209: the demo page itself (served to a client)
    "/": (200, "text/html; charset=utf-8", "<html><body>gradio demo</body></html>"),
    # benign control: must NOT match the markers
    "/benign": (200, "text/plain", "hello"),
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _serve(self, body_read: bool) -> None:
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length") or 0)
        if body_read and length:
            self.rfile.read(length)  # read and discard; never used
        status, ctype, body = ROUTES.get(path, (404, "text/plain", "not found"))
        payload = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = lambda self: self._serve(False)  # noqa: E731
    do_POST = lambda self: self._serve(True)  # noqa: E731

    def log_message(self, fmt, *args):  # keep stderr quiet for the test
        pass


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    args = [a for a in sys.argv[1:]]
    bind = "127.0.0.1"
    if "--bind" in args:
        i = args.index("--bind")
        bind = args[i + 1] if i + 1 < len(args) else bind
        del args[i:i + 2]
    if not args:
        print(__doc__)
        return 2
    port = int(args[0])
    server = HTTPServer((bind, port), Handler)
    try:
        while True:
            server.handle_request()   # serve until the test driver kills us
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())