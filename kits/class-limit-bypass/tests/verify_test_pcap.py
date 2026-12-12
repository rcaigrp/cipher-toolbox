#!/usr/bin/env python3
"""verify_test_pcap.py — structural check of a pcap built by make_test_pcap.py.

Re-parses the file, checks the global header, IPv4 header/length/protocol and
recomputes every TCP checksum (pseudo-header included). Expects two flows:
flow 1 chunked upload (PSH with payload, flags 0x18), flow 2 plain POST.

Read-only. Exit 0 = valid, 1 = invalid.
Usage: python3 verify_test_pcap.py [in.pcap]   (default: /tmp/class-limit-bypass-test.pcap)
"""
import struct
import sys
from pathlib import Path


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) + data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def main() -> int:
    path = Path(sys.argv[1] if len(sys.argv) > 1
                else "/tmp/class-limit-bypass-test.pcap")
    if not path.exists():
        print(f"FAIL: {path} not found")
        return 1
    data = path.read_bytes()
    if data[:4] != b"\xd4\xc3\xb2\xa1":
        print("FAIL: bad pcap magic")
        return 1
    if struct.unpack("<H", data[4:6])[0] != 2 or struct.unpack("<H", data[6:8])[0] != 4:
        print("FAIL: bad pcap version")
        return 1

    off = 24
    frames = 0
    flows = set()
    psh_payload = 0
    while off < len(data):
        if off + 16 > len(data):
            print("FAIL: truncated record header")
            return 1
        _ts, _tu, cap, _orig = struct.unpack("<IIII", data[off:off + 16])
        off += 16
        if off + cap > len(data):
            print("FAIL: truncated frame")
            return 1
        pkt = data[off:off + cap]
        off += cap
        frames += 1

        if len(pkt) < 14 + 20:
            print(f"FAIL frame {frames}: too short")
            return 1
        if pkt[12:14] != b"\x08\x00":
            print(f"FAIL frame {frames}: not IPv4/IPv4")
            return 1
        ip = pkt[14:]
        if ip[0] != 0x45:
            print(f"FAIL frame {frames}: bad IP version/IHL")
            return 1
        tot = struct.unpack("!H", ip[2:4])[0]
        if tot != len(ip):
            print(f"FAIL frame {frames}: IP total length {tot} != {len(ip)}")
            return 1
        if ip[9] != 6:
            print(f"FAIL frame {frames}: IP protocol {ip[9]} != 6 (TCP)")
            return 1

        tcp = ip[20:tot]
        if len(tcp) < 20:
            print(f"FAIL frame {frames}: truncated TCP")
            return 1
        sport, dport = struct.unpack("!HH", tcp[:4])
        doff = tcp[12] >> 4
        if doff != 5 or tot != len(ip):
            print(f"FAIL frame {frames}: bad TCP data offset {doff}")
            return 1
        ck_got = struct.unpack("!H", tcp[16:18])[0]
        tcp0 = tcp[:16] + b"\x00\x00" + tcp[18:]
        pseudo = ip[12:20] + struct.pack(">BBH", 0, 6, tot)  # src, dst, zero, proto, TCP len
        ck_exp = checksum(pseudo + tcp0)
        if ck_got != ck_exp:
            print(f"FAIL frame {frames}: TCP checksum {ck_got:#06x} != {ck_exp:#06x}")
            return 1
        flows.add((sport, dport))
        if tcp[13] & 0x18 == 0x18 and len(tcp) > 20:  # PSH+ACK with payload
            psh_payload += 1
        print(f"frame {frames}: {sport} -> {dport} flags={tcp[13]:#04x} "
              f"plen={len(tcp) - 20} checksum ok")

    if frames != 12:
        print(f"FAIL: expected 12 frames, got {frames}")
        return 1
    if len(flows) != 4:  # 2 flows x 2 directions
        print(f"FAIL: expected 4 (src,dst,port) tuples, got {sorted(flows)}")
        return 1
    if psh_payload < 2:
        print(f"FAIL: expected at least 2 PSH payload frames, got {psh_payload}")
        return 1
    print(f"OK: {frames} frames, 2 flows, all checksums valid, {psh_payload} PSH payload frames")
    return 0


if __name__ == "__main__":
    sys.exit(main())