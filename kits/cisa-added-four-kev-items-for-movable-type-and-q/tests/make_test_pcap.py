#!/usr/bin/env python3
"""make_test_pcap.py - build a synthetic pcap of HTTP requests to exercise
rules/catdv_mt_kev.rules.

Offline and loopback-only: the pcap is written to a FILE and replayed with
`suricata -r`. No packets are transmitted, no port is opened, no host is
contacted and no live capture runs.

Packet layout per flow (verified against Suricata 7.0.10 on this machine):
  SYN (client->server), SYN-ACK (server->client), ACK, PSH-ACK with the HTTP
  request, then a bare ACK from the client to the server.

Two gotchas that cost hours and are encoded here:
  * `flow:to_server,established` needs a real handshake - without SYN/SYN-ACK
    the HTTP engine never reassembles and NO rule fires.
  * The client->server FIN must be sent as a plain ACK (flags 0x10), not
    FIN-ACK (0x11). With FIN-ACK on the client side Suricata closed the flow
    early and the request was not inspected.

Usage: python3 tests/make_test_pcap.py [output.pcap]
"""
import socket
import struct
import sys

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1

# (label, method, uri, sid the kit rule is expected to fire, or None benign)
REQUESTS = [
    ("wizard",         "GET",  "/mt-wizard.cgi",                          "2026122301"),
    ("dataapi",        "GET",  "/mt-data-api.cgi",                        "2026122302"),
    ("upgrade",        "GET",  "/mt-upgrade.cgi",                         "2026122303"),
    ("check",          "GET",  "/mt-check.cgi",                           "2026122306"),
    ("catdv_userpost", "POST", "/api/v1/user/create",                     "2026122305"),
    ("sqli_union",     "GET",  "/s?q=x%27+union+select+1,2",              "2026122304"),
    ("sqli_union_sp",  "GET",  "/s?q=x%27+union%20select%20password+from+users--", "2026122304"),
    ("sqli_infschema", "GET",  "/s?q=x%27+union+select+table_name+from+information_schema.tables", "2026122308"),
    ("sqli_sleep",     "GET",  "/s?q=x%27+and+sleep(5)+--",               "2026122309"),
    ("sqli_benchmark", "GET",  "/s?q=x%27+and+benchmark(1000,md5(%27a%27))", "2026122310"),
    ("benign_index",   "GET",  "/index.html",                             None),
    ("benign_search",  "GET",  "/?name=catdv+movie+clip",                 None),
    ("benign_api",     "GET",  "/api/status",                             None),
]

SYN, SYN_ACK, ACK, PSH_ACK = 0x02, 0x12, 0x10, 0x18


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def segment(src_ip, dst_ip, sport, dport, seq, ack, flags, payload=b"",
            ident=0x3000, window=64240):
    """One IPv4/TCP segment with correct IPv4 and TCP checksums."""
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, 20 + len(payload))
    thdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags,
                       0, window, 0)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags,
                      checksum(pseudo + thdr + payload), window, 0) + payload
    total = 20 + len(tcp)
    ihdr = struct.pack("!BBHHHBBH", 0x45, 0, total, ident, 0x4000, 64, 6, 0)
    ip = struct.pack("!BBHHHBBH", 0x45, 0, total, ident, 0x4000, 64, 6,
                     checksum(ihdr + src_ip + dst_ip)) + src_ip + dst_ip
    return ip + tcp


def build_pcap(path: str) -> int:
    out = bytearray(struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0, 65535,
                                LINKTYPE_ETHERNET))
    src_mac = bytes.fromhex("020000000001")
    dst_mac = bytes.fromhex("020000000002")
    src_ip = socket.inet_aton("127.0.0.1")
    dst_ip = socket.inet_aton("127.0.0.1")

    def frame(ip_tcp: bytes, ts: int) -> bytes:
        eth = dst_mac + src_mac + struct.pack("!H", 0x0800) + ip_tcp
        return struct.pack("<IIII", ts, 0, len(eth), len(eth)) + eth

    for i, (label, method, uri, _sid) in enumerate(REQUESTS):
        sport, dport = 41000 + i, 80
        seq, ack_seq = 1000 + i, 5000 + i
        ts = 1766534400 + i
        ident = 0x3000 + i

        out += frame(segment(src_ip, dst_ip, sport, dport, seq, 0, SYN,
                             ident=ident), ts)
        out += frame(segment(dst_ip, src_ip, dport, sport, ack_seq,
                             seq + 1, SYN_ACK, ident=ident), ts)
        out += frame(segment(src_ip, dst_ip, sport, dport, seq + 1,
                             ack_seq + 1, ACK, ident=ident), ts)

        payload = (
            f"{method} {uri} HTTP/1.1\r\n"
            "Host: 127.0.0.1\r\n"
            "User-Agent: kit-selftest\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode()
        out += frame(segment(src_ip, dst_ip, sport, dport, seq + 1,
                             ack_seq + 1, PSH_ACK, payload,
                             ident=ident), ts + 1)
        # plain ACK, not FIN-ACK - see module docstring
        out += frame(segment(src_ip, dst_ip, sport, dport,
                             seq + 1 + len(payload), ack_seq + 1, ACK,
                             ident=ident), ts + 2)

    with open(path, "wb") as fh:
        fh.write(out)
    return len(REQUESTS)


if __name__ == "__main__":
    dest = sys.argv[1] if len(sys.argv) > 1 else "test_traffic.pcap"
    n = build_pcap(dest)
    print(f"wrote {n} synthetic HTTP flows (handshake + request + ack) to {dest}")