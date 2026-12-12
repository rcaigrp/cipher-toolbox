#!/usr/bin/env python3
"""make_test_pcap.py — build a small pcap for smoke-testing detection/suricata.rules.

Writes a pcap with two complete TCP flows (real SYN / SYN-ACK / ACK handshake,
valid IPv4 and TCP checksums):

  flow 1  chunked POST to an upload-looking path with a long multipart boundary
          -> should trip the LIMIT-BYPASS rules
  flow 2  plain small POST with Content-Length, no chunked header
          -> should NOT trip them (negative control)

Read-only tool: it only writes the one pcap file you name.

Usage:  python3 make_test_pcap.py [out.pcap]
"""
import struct
import sys

IP = (10, 0, 0, 1)
SRV = (10, 0, 0, 2)


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def ipv4(src, dst, payload_len):
    # fields: ver/IHL, DSCP/ECN, total length, id, flags/frag, TTL, protocol,
    # header checksum, src, dst  (the old format string had 9 slots for 10
    # fields and put the protocol byte in the TTL slot).
    total = 20 + payload_len
    hdr = struct.pack(">BBHHHBBH", 0x45, 0, total, 0, 0x4000, 64, 6, 0)
    return hdr + bytes(src) + bytes(dst)


def frame(src, dst, sport, dport, flags, payload=b"", seq=0, ack=0):
    ip = ipv4(src, dst, 20 + len(payload))
    # pseudo-header TCP length must match the IP total length (20 IP hdr + TCP hdr + payload)
    pseudo = bytes(src) + bytes(dst) + struct.pack(">BBH", 0, 6, 40 + len(payload))
    ck = checksum(pseudo + struct.pack(">HHIIBBHHH", sport, dport, seq, ack,
                                       5 << 4, flags, 8192, 0, 0) + payload)
    tcp = struct.pack(">HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 8192, ck, 0)
    eth = bytes.fromhex("000c29000001" "000c29000002") + b"\x08\x00"
    return eth + ip + tcp + payload


PCAP_MAGIC = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
SYN, ACK, PSH_ACK, FIN_ACK = 0x02, 0x10, 0x18, 0x11


def flow_frames(sport, dport, body):
    c, s = 1000, 5000
    return [
        frame(IP, SRV, sport, dport, SYN, seq=c),
        frame(SRV, IP, dport, sport, 0x12, seq=s, ack=c + 1),
        frame(IP, SRV, sport, dport, ACK, seq=c + 1, ack=s + 1),
        frame(IP, SRV, sport, dport, PSH_ACK, payload=body, seq=c + 1, ack=s + 1),
        frame(IP, SRV, sport, dport, FIN_ACK, seq=c + 1 + len(body), ack=s + 1),
        frame(SRV, IP, dport, sport, ACK, seq=s + 1, ack=c + 2 + len(body)),
    ]


def write_pcap(path, frames):
    with open(path, "wb") as fh:
        fh.write(PCAP_MAGIC)
        for f in frames:
            fh.write(struct.pack("<IIII", 0, 0, len(f), len(f)))
            fh.write(f)


def main():
    out = sys.argv[1] if len(sys.argv) > 1 else "class_limit_bypass_test.pcap"
    chunked = (b"POST /api/v1/files/upload HTTP/1.1\r\nHost: t\r\n"
               b"Transfer-Encoding: chunked\r\n"
               b"Content-Type: multipart/form-data; boundary=" + b"A" * 200 + b"\r\n\r\n"
               b"5\r\nhello\r\n0\r\n\r\n")
    plain = b"POST /index.html HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n"
    frames = flow_frames(20001, 80, chunked) + flow_frames(20002, 80, plain)
    write_pcap(out, frames)
    print(f"wrote {out}: {len(frames)} frames, 2 flows")


if __name__ == "__main__":
    main()