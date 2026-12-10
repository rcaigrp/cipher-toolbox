#!/usr/bin/env python3
"""Generate a synthetic pcap to validate the kit's Suricata rules.

The packets are plain HTTP requests to the TEST-NET address 192.0.2.10
(RFC 5737 documentation range — not a real host), with a proper TCP
handshake so Suricata's stream engine tracks the flow and the http
keywords see the request line. They mimic the request shapes described in
the CVE-2026-135497 NVD record so we can confirm the rules fire on the
hostile shapes and stay quiet on benign traffic. No exploit code, no real
targets.

Usage: .venv/bin/python tests/make_test_pcap.py tests/sample.pcap
"""
import sys
from scapy.all import IP, TCP, Raw, wrpcap

DST = "192.0.2.10"   # RFC 5737 test net
SRC = "192.0.2.200"

def connection(uri, sport):
    """One full TCP connection carrying a single GET request."""
    req = f"GET {uri} HTTP/1.1\r\nHost: {DST}\r\nUser-Agent: curl/8.0\r\n\r\n"
    pkts = [
        IP(src=SRC, dst=DST) / TCP(sport=sport, dport=80, flags="S", seq=1000),
        IP(src=DST, dst=SRC) / TCP(sport=80, dport=sport, flags="SA", seq=5000, ack=1001),
        IP(src=SRC, dst=DST) / TCP(sport=sport, dport=80, flags="A", seq=1001, ack=5001),
        IP(src=SRC, dst=DST) / TCP(sport=sport, dport=80, flags="PA", seq=1001, ack=5001) / Raw(load=req),
        IP(src=DST, dst=SRC) / TCP(sport=80, dport=sport, flags="FA", seq=5001, ack=1001 + len(req)),
    ]
    return pkts

# (uri, expected) — expected is documentation only; assertions live in
# tests/test_suricata.sh which greps fast.log for the sids.
URIS = [
    "/api-third-party/download/extdisks../etc/config/account",          # raw traversal
    "/api-third-party/download/extdisks%2e%2e%2fetc%2fconfig%2faccount", # encoded traversal
    "/api-third-party/download/extdisks%252e%252e/etc/passwd",          # double-encoded
    "/api-third-party/download/extdisks",                               # bare endpoint
    "/index.html",                                                      # benign
    "/api-third-party/other",                                           # benign
    "/static/app.js",                                                   # benign
]

packets = []
for i, uri in enumerate(URIS):
    packets += connection(uri, sport=40000 + i)

out = sys.argv[1] if len(sys.argv) > 1 else "tests/sample.pcap"
wrpcap(out, packets)
print(f"wrote {len(packets)} packets ({len(URIS)} connections) to {out}")
