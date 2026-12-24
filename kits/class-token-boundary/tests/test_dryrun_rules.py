#!/usr/bin/env python3
"""Local dry-run test for detections/token_boundary.rules.

Loopback-only (127.0.0.1 — never any other machine) smoke test of the
Suricata rule *shapes*. It does NOT depend on a packet capture working:
each synthetic request is (re)dissected through scapy's own HTTP layer
(built -> re-parsed as HTTPRequest, the same parsing Suricata does in
spirit) and its request line + Cookie header are fed to the same PCRE
shapes used by the rules. Capture over a real AF_PACKET socket is
attempted first; if the environment blocks it, the test degrades to pure
in-process build+dissect and prints a notice.

This validates detection logic, not a live Suricata engine (suricata is
not installable on this Debian image).
"""
import re
import sys
import threading
import warnings

from scapy.layers.http import HTTPRequest
from scapy.layers.inet import IP, TCP
from scapy.sendrecv import sendp
from scapy.volatile import RandShort

# Same shapes as detections/token_boundary.rules (kept in sync manually).
RULE_PCRE = {
    9000001: re.compile(rb"state=[^&]*[|;]", re.I),
    9000002: re.compile(rb"scope=[^&]*[:|;]", re.I),
    9000003: re.compile(rb"(session|scope|identity|principal)[^=]*=[^;]*(%7B|%5B|%22|%7D|%5D)", re.I),
}

CASES = [
    # (name, request-line, cookie-header-or-None, expected_sid)
    ("benign OAuth redirect", b"GET /login?state=abc123&code=xyz HTTP/1.1", None, None),
    ("state with pipe injection", b"GET /oauth/callback?state=a|b HTTP/1.1", None, 9000001),
    ("state with semicolon injection", b"GET /cb?state=x;y HTTP/1.1", None, 9000001),
    ("scope with colon", b"GET /token?scope=read:admin HTTP/1.1", None, 9000002),
    ("scope with pipe", b"GET /token?scope=a|b HTTP/1.1", None, 9000002),
    ("cookie identity blob", b"GET /app HTTP/1.1",
     b"session_scope=%7B%22sub%22%3A%22a%22%7D", 9000003),
    ("cookie scope bracket", b"GET /api HTTP/1.1",
     b"scope_token=abc%5Bdef%5D", 9000003),
    ("benign session cookie", b"GET /app HTTP/1.1",
     b"session_id=deadbeefcafe", None),
]


def build_request(reqline, cookie):
    """Build an HTTP request packet (raw IP, loopback)."""
    method, rest = reqline.split(b" ", 1)
    path, _version = rest.split(b" ", 1)
    kwargs = {
        "Method": method,
        "Path": path,
        "Http_Version": _version,
        "Host": b"127.0.0.1",
        "User_Agent": b"detection-dry-run",
    }
    if cookie is not None:
        kwargs["Cookie"] = cookie
    return IP(dst="127.0.0.1", src="127.0.0.1") / \
        TCP(sport=RandShort(), dport=80, flags="PA") / HTTPRequest(**kwargs)


def extract(frame: bytes):
    """Dissect a raw IP frame with scapy's HTTP parser; return (hay, sids)."""
    pkt = IP(frame)
    if not pkt.haslayer(HTTPRequest):
        return None, set()
    http = pkt[HTTPRequest]
    method = http.Method.decode() if isinstance(http.Method, bytes) else http.Method
    path = http.Path.decode() if isinstance(http.Path, bytes) else http.Path
    cookie_hdr = http.fields.get(b"Cookie") or http.fields.get("Cookie") or b""
    if isinstance(cookie_hdr, bytes):
        cookie_hdr = cookie_hdr.decode("latin-1")
    hay = (method + " " + path + " " + cookie_hdr).encode()
    sids = {sid for sid, pat in RULE_PCRE.items() if pat.search(hay)}
    return hay, sids


def run_case(name, reqline, cookie, expected, frame):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        hay, sids = extract(frame)
    if hay is None:
        print(f"  [ERROR] {name}: HTTP dissect failed")
        return 1
    hit = max(sids) if sids else None
    ok = (hit == expected)
    print(f"  [{'OK' if ok else 'MISMATCH'}] {name}: expected sid {expected}, got {hit}")
    return 0 if ok else 1


def main():
    failures = 0

    # --- Phase 1: attempt a real loopback capture (best effort) -----------
    captured_frames = []
    try:
        import socket
        s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
        s.bind(("lo", 0))
        s.settimeout(1.0)

        def capture():
            while len(captured_frames) < len(CASES) + 2:
                try:
                    captured_frames.append(s.recv(65535))
                except OSError:
                    break

        th = threading.Thread(target=capture, daemon=True)
        th.start()
        for name, reqline, cookie, _ in CASES:
            sendp(build_request(reqline, cookie), iface="lo", verbose=0)
        th.join(timeout=3)
        s.close()
    except Exception as e:  # noqa: BLE001 - environment may block AF_PACKET
        captured_frames = []
        print(f"notice: live loopback capture unavailable ({type(e).__name__}); "
              "falling back to in-process build+dissect")

    if captured_frames:
        print(f"captured {len(captured_frames)} frame(s) on loopback")
        for name, reqline, cookie, expected in CASES:
            method, rest = reqline.split(b" ", 1)
            line_part = method + b" " + rest.rsplit(b" ", 1)[0]
            hay, sids = None, set()
            for frame in captured_frames:
                h, sn = extract(frame)
                if h and line_part in h:
                    hay, sids = h, sn
                    break
            if hay is None:
                print(f"  [ERROR] {name}: not found in captured frames")
                failures += 1
                continue
            hit = max(sids) if sids else None
            ok = (hit == expected)
            if not ok:
                failures += 1
            print(f"  [{'OK' if ok else 'MISMATCH'}] {name}: expected sid {expected}, got {hit}")
    else:
        print("captured 0 frames on loopback (environment); using in-process build+dissect")
        for name, reqline, cookie, expected in CASES:
            frame = build_request(reqline, cookie).build()
            failures += run_case(name, reqline, cookie, expected, frame)

    print("RESULT:", "PASS" if failures == 0 else f"FAIL ({failures})")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())