"""Raw HTTP requests over a real local TCP connection (preserves exact header
casing) so Suricata sees proper streams and our rules' case handling is tested.
Localhost only, no exploit code."""
import socket
import sys

host, port = "127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 4080

cases = [
    ("benign-json", 'POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}'),
    ("plain-form-ct", 'POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 3\r\n\r\na=1'),
    ("mixedcase-form-ct", 'POST /v1/chat/completions HTTP/1.1\r\nHost: x\r\nContent-Type: Application/X-Www-Form-Urlencoded\r\nContent-Length: 3\r\n\r\na=1'),
    ("spend-injection", 'POST /v1/spend/logs HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 30\r\n\r\n{"q": "1 union/*x*/select 2"}'),
]

for name, raw in cases:
    with socket.create_connection((host, port), timeout=5) as s:
        s.sendall(raw.encode())
        try:
            s.recv(200)
        except OSError:
            pass
    print(f"[sent] {name}")