#!/usr/bin/env python3
"""Hold two loopback/any listeners on ITSM-typical ports for N seconds (test helper)."""
import socket
import sys
import time

hold = int(sys.argv[1]) if len(sys.argv) > 1 else 60
socks = []
for port, addr in ((8080, "0.0.0.0"), (8009, "127.0.0.1")):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(5)
    socks.append(s)
    print(f"listening {addr}:{port}", flush=True)
time.sleep(hold)