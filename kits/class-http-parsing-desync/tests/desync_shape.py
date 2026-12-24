#!/usr/bin/env python3
"""Local, defensive test: reproduce the framing-desync SHAPE that HTTP request
smuggling exploits rely on, using only 127.0.0.1 sockets.

This is NOT an exploit and is not weaponised: it shows how a hop that parses
Content-Length strictly can leave a second request's bytes in the connection
buffer, where the next hop re-parses them as a fresh request. That is the
behaviour the Suricata/Sigma rules in this kit look for.

Run:  python3 tests/desync_shape.py     (no external connections, no payload files)
"""
import socket
import threading
import time

BACKEND_PORT = 18081  # local test port, loopback only


def backend_loop(seen, stop_at):
    """A strict Content-Length parser: headers, then exactly N body bytes.

    Anything after the declared body stays in the buffer and is treated as the
    start of the NEXT request on the same connection - the desync shape.
    """
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", BACKEND_PORT))
    srv.listen(1)
    srv.settimeout(1)
    while time.time() < stop_at:
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            continue
        conn.settimeout(3)
        buf = b""
        while time.time() < stop_at:
            try:
                data = conn.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            buf += data
            while b"\r\n\r\n" in buf:
                head, _, rest = buf.partition(b"\r\n\r\n")
                cl = 0
                for line in head.split(b"\r\n"):
                    if line.lower().startswith(b"content-length:"):
                        cl = int(line.split(b":")[1].strip() or 0)
                if len(rest) < cl:
                    break
                body = rest[:cl]
                buf = rest[cl:]
                seen.append((head.split(b"\r\n")[0], body))
            if seen and time.time() > stop_at - 1:
                break
        try:
            conn.close()
        except OSError:
            pass
    srv.close()


def main():
    stop_at = time.time() + 12
    seen = []
    t = threading.Thread(target=backend_loop, args=(seen, stop_at), daemon=True)
    t.start()
    time.sleep(0.5)

    # One connection, two requests written back-to-back: the second request's
    # bytes sit after the first request's declared body, exactly where a
    # smuggling attack leaves them. Defensive demo only - both requests are
    # plain, harmless GETs and nothing is sent to any real server.
    req = (
        b"POST /first HTTP/1.1\r\n"
        b"Host: 127.0.0.1\r\n"
        b"Content-Length: 5\r\n"
        b"\r\n"
        b"hello"
        b"GET /second HTTP/1.1\r\n"
        b"Host: 127.0.0.1\r\n"
        b"\r\n"
    )
    c = socket.create_connection(("127.0.0.1", BACKEND_PORT), timeout=5)
    c.sendall(req)
    time.sleep(2)
    c.close()
    time.sleep(1)

    ok = False
    for head, body in seen:
        print("backend saw request head:", head.decode(errors="replace"))
        if b"/second" in head:
            ok = True
    if ok:
        print("RESULT: PASS - strict-CL hop re-parsed leftover bytes as a new request")
        print("(the desync shape the detection rules in this kit look for)")
        return 0
    print("RESULT: FAIL - leftover bytes were not re-parsed as a request")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())