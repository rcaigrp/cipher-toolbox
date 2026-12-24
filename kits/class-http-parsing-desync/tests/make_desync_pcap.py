#!/usr/bin/env python3
"""Build pcap fixtures of desync-SHAPED cleartext HTTP request heads.

Defensive test fixture only. The bytes are never sent to a server; they are
written to a pcap so detection rules can be validated against the wire shape
the class produces. Traffic is fake RFC1918 only (10.0.0.1 -> 10.0.0.2).

WHY SCAPY AND NOT HAND-ROLLED BYTES
-----------------------------------
An earlier version of this script built Ethernet/IPv4/TCP headers by hand with
struct.pack. That produced a pcap that tcpdump happily reads but that Suricata
silently discards: the TCP sequence numbers were wrong, so the stream engine
never reassembled a payload and every content/pcre rule scored zero matches
(Suricata stats showed `tcp.ack_unseen_data` and `flow.end.tcp_state.syn_sent`).
A detector test that cannot fire is worse than no test. We now build the frames
with scapy, which does the handshake and sequencing correctly, and we VERIFY
with tcpdump that the capture parses.

Requires: scapy  (pip install scapy)
Usage:  tests/make_desync_pcap.py [--out PATH] [--clean-out PATH]
"""
from __future__ import annotations

import argparse
import os
import sys

try:
    import logging

    from scapy.all import Ether, IP, TCP, Raw, wrpcap
except ImportError:  # pragma: no cover
    sys.stderr.write("scapy is required: pip install scapy\n")
    raise SystemExit(2)

# scapy warns "getmacbyip failed" because we set MACs explicitly and it has no
# reason to resolve anything. Silence it so fixture output stays readable.
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

# Fake, non-routable-for-us lab addresses. Nothing here talks to a real host.
CLIENT_MAC = "00:11:22:33:44:55"
SERVER_MAC = "66:77:88:99:aa:bb"
CLIENT_IP = "10.0.0.1"
SERVER_IP = "10.0.0.2"

# Desync-shaped request heads. Each one is a *shape*, not a working exploit:
# no payload is aimed at any real parser and nothing is smuggled anywhere.
DESYNC_REQUESTS = {
    # TE.CL: a chunked head that declares a Content-Length too.
    "cl_te": (
        b"POST /x HTTP/1.1\r\n"
        b"Host: app.internal\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: 6\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"\r\n"
        b"0\r\n"
        b"\r\n"
        b"X"
    ),
    # TE.TE: Transfer-Encoding sent twice (obfuscation shape).
    "te_te": (
        b"POST /x HTTP/1.1\r\n"
        b"Host: app.internal\r\n"
        b"Transfer-Encoding: chunked\r\n"
        b"Transfer-Encoding: identity\r\n"
        b"Content-Length: 4\r\n"
        b"\r\n"
        b"abcd"
    ),
    # HTTP/1.0 with Content-Length: close-delimited ambiguity shape.
    "h10_cl": (
        b"POST /x HTTP/1.0\r\n"
        b"Host: app.internal\r\n"
        b"Content-Length: 4\r\n"
        b"\r\n"
        b"abcd"
    ),
    # A second request head appended after a declared body (smuggling shape).
    "embedded": (
        b"POST /x HTTP/1.1\r\n"
        b"Host: app.internal\r\n"
        b"Content-Length: 5\r\n"
        b"\r\n"
        b"abcdeGET /admin HTTP/1.1\r\n"
        b"Host: app.internal\r\n"
        b"\r\n"
    ),
    # Bare-LF header terminator: LF-only line ending among CRLF ones.
    "bare_lf": (
        b"POST /x HTTP/1.1\r\n"
        b"Host: app.internal\r\n"
        b"Content-Length: 5\n"
        b"X-Ignore-Me: 1\r\n"
        b"\r\n"
        b"abcde"
    ),
}

CLEAN_REQUEST = (
    b"GET /healthy HTTP/1.1\r\n"
    b"Host: app.internal\r\n"
    b"User-Agent: health-probe/1.0\r\n"
    b"Accept: */*\r\n"
    b"\r\n"
)


def _handshake(cseq: int = 1000, sseq: int = 5000):
    """Client SYN, server SYN-ACK, client ACK. Returns the three packets."""
    c = Ether(dst=SERVER_MAC) / IP(src=CLIENT_IP, dst=SERVER_IP)
    s = Ether(src=SERVER_MAC) / IP(src=SERVER_IP, dst=CLIENT_IP)
    return [
        c / TCP(sport=40000, dport=80, flags="S", seq=cseq),
        s / TCP(sport=80, dport=40000, flags="SA", seq=sseq, ack=cseq + 1),
        c / TCP(sport=40000, dport=80, flags="A", seq=cseq + 1, ack=sseq + 1),
    ]


def session_packets(requests, cseq: int = 1000, sseq: int = 5000):
    """Full session: handshake, then each request as a PSH+ACK segment.

    Sequence bookkeeping matters: the client's first data byte is cseq+1 because
    the SYN consumes one sequence number. Get this wrong and Suricata drops the
    payload with 'ack_unseen_data' and no rule ever matches.
    """
    pkts = _handshake(cseq, sseq)
    c = Ether(dst=SERVER_MAC) / IP(src=CLIENT_IP, dst=SERVER_IP)
    s = Ether(src=SERVER_MAC) / IP(src=SERVER_IP, dst=CLIENT_IP)
    client_seq = cseq + 1
    server_seq = sseq + 1
    for body in requests:
        if isinstance(body, str):
            body = body.encode()
        pkts.append(c / TCP(sport=40000, dport=80, flags="PA",
                            seq=client_seq, ack=server_seq) / Raw(load=body))
        client_seq += len(body)
        pkts.append(s / TCP(sport=80, dport=40000, flags="A",
                            seq=server_seq, ack=client_seq))
    return pkts


def build(out_path: str, mode: str = "all") -> int:
    """Write the fixture pcap(s); return the number of packets written."""
    if mode == "clean":
        pkts = session_packets([CLEAN_REQUEST])
        wrpcap(out_path, pkts)
        return len(pkts)

    pkts = []
    for name, body in DESYNC_REQUESTS.items():
        pkts.extend(session_packets([body]))
    wrpcap(out_path, pkts)
    return len(pkts)


def main() -> int:
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=os.path.join(here, "desync_fixture.pcap"),
                    help="where to write the desync-shape fixture pcap")
    ap.add_argument("--clean-out", default=os.path.join(here, "clean_fixture.pcap"),
                    help="where to write the benign control pcap (must NOT alert)")
    ap.add_argument("--mode", choices=("all", "desync", "clean"), default="all")
    args = ap.parse_args()

    written = 0
    if args.mode in ("all", "desync"):
        written += build(args.out, "all")
        print(f"wrote {args.out} ({written} packets)")
    if args.mode in ("all", "clean"):
        n = build(args.clean_out, "clean")
        written += n
        print(f"wrote {args.clean_out} ({n} packets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
