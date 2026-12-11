#!/usr/bin/env python3
"""Build a synthetic TEST-NET pcap (RFC 5737 / 10.0.0.0/8 only) for the
CVE-2026-77624 Suricata kit rules. Pure test fixture: fake plaintext HTTP
requests to a fake Kargo API host. No real hosts, no real traffic.

Flows:
  1. POST /api/v1beta1/resources with a Role body        -> expect POST + body rules
  2. POST /api/v1beta1/stages  with a Stage body         -> benign, expect NO alert
  3. PUT  /api/v1beta1/resources with a ServiceAccount
     carrying an rbac.kargo.akuity.io/claim.* annotation -> expect PUT + body rules
"""
import sys

from scapy.all import IP, Ether, Raw, TCP, wrpcap


def http_req(method: str, path: str, body: str) -> bytes:
    return (
        f"{method} {path} HTTP/1.1\r\n"
        "Host: kargo.example.internal\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
        f"{body}"
    ).encode()


FLOWS = [
    (40001, "POST", "/api/v1beta1/resources",
     "kind: Role\nmetadata:\n  name: evil\nrules:\n- apiGroups: ['*']\n  verbs: ['*']\n"),
    (40002, "POST", "/api/v1beta1/stages",
     "kind: Stage\nmetadata:\n  name: benign\n"),
    (40003, "PUT", "/api/v1beta1/resources",
     "kind: ServiceAccount\nmetadata:\n  annotations:\n    rbac.kargo.akuity.io/claim.github-user: attacker\n"),
]

CLIENT = ("10.0.0.10", "00:11:22:33:44:55")
SERVER = ("10.0.0.20", "66:77:88:99:aa:bb")


def build(path: str) -> int:
    pkts = []
    for sport, method, url, body in FLOWS:
        payload = http_req(method, url, body)
        cs, cm = CLIENT
        ss, sm = SERVER
        eth_c2s = Ether(dst=sm, src=cm)
        eth_s2c = Ether(dst=cm, src=sm)
        # handshake
        pkts.append(eth_c2s / IP(src=cs, dst=ss) /
                    TCP(sport=sport, dport=80, flags="S", seq=1000))
        pkts.append(eth_s2c / IP(src=ss, dst=cs) /
                    TCP(sport=80, dport=sport, flags="SA", seq=5000, ack=1001))
        pkts.append(eth_c2s / IP(src=cs, dst=ss) /
                    TCP(sport=sport, dport=80, flags="A", seq=1001, ack=5001))
        # request (single segment, well under MSS)
        pkts.append(eth_c2s / IP(src=cs, dst=ss) /
                    TCP(sport=sport, dport=80, flags="PA", seq=1001, ack=5001) /
                    Raw(load=payload))
        # server ACK
        pkts.append(eth_s2c / IP(src=ss, dst=cs) /
                    TCP(sport=80, dport=sport, flags="A", seq=5001,
                        ack=1001 + len(payload)))
    wrpcap(path, pkts)
    return len(pkts)


if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/test.pcap"
    n = build(out)
    print(f"built {out} with {n} packets")