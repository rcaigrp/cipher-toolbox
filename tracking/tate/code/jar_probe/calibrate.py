#!/usr/bin/env python3
"""Tate's tool: print what shirudo's util/jar.c answers for a manifest body.

Builds the body into a minimal stored, one-entry zip and drives the project's
own reader functions through a small C harness. Used to check, before writing
an expectation, what the reader actually does. Not part of the project.

Usage: python3 calibrate.py [repo]
"""
import os
import struct
import subprocess
import sys
import tempfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "src")

DRIVER = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "jar.h"

int main(int argc, char **argv)
{
	FILE *f = fopen(argv[1], "rb");
	static __u8 jar[1 << 22];
	size_t len = fread(jar, 1, sizeof(jar), f);
	__u32 ver = 0;
	int r;

	fclose(f);
	r = jar_premain_class(jar, len);
	printf("premain=%d agent=%d shield=%d affects=%d required=%d ver=%d verout=%u fault=%s\n",
	       r, jar_agent_class(jar, len), jar_shield_class(jar, len),
	       jar_shield_affects(jar, len), jar_shield_required(jar, len),
	       jar_agent_version(jar, len, &ver), ver,
	       jar_manifest_fault(r));
	return 0;
}
"""


def build_manifest_zip(path, manifest):
    """A minimal stored, one-entry zip. Each header is written field by field
    so the struct format strings cannot disagree with the comments."""
    import struct as _s

    def u8(v):
        return _s.pack("<B", v)

    def u16(v):
        return _s.pack("<H", v)

    def u32(v):
        return _s.pack("<I", v)

    name = b"META-INF/MANIFEST.MF"
    data = manifest
    crc = zlib.crc32(data) & 0xFFFFFFFF
    n = len(name)

    out = bytearray()
    local = len(out)
    out += u32(0x04034B50)  # local file header signature
    out += u16(20)          # version needed
    out += u16(0)           # general purpose flags
    out += u16(0)           # method: stored
    out += u16(0)           # mod time
    out += u16(0)           # mod date
    out += u32(crc)         # crc-32
    out += u32(len(data))   # compressed size
    out += u32(len(data))   # uncompressed size
    out += u16(n)           # file name length
    out += u16(0)           # extra field length
    out += name
    out += data

    cd = len(out)
    out += u32(0x02014B50)  # central directory signature
    out += u16(20)          # version made by
    out += u16(20)          # version needed
    out += u16(0)           # flags
    out += u16(0)           # method
    out += u16(0)           # time
    out += u16(0)           # date
    out += u32(crc)         # crc-32
    out += u32(len(data))   # compressed size
    out += u32(len(data))   # uncompressed size
    out += u16(n)           # file name length
    out += u16(0)           # extra length
    out += u16(0)           # comment length
    out += u16(0)           # disk number start
    out += u16(0)           # internal attrs
    out += u32(0)           # external attrs
    out += u32(local)       # relative offset of local header
    out += name

    out += u32(0x06054B50)  # end of central directory signature
    out += u16(0)           # disk number
    out += u16(0)           # disk with the directory
    out += u16(1)           # entries on this disk
    out += u16(1)           # total entries
    out += u32(len(out) - cd + 46 + n)  # size of the directory
    out += u32(cd)          # offset of the directory
    out += u16(0)           # comment length

    with open(path, "wb") as f:
        f.write(out)


CASES = [
    ("well formed", b"Manifest-Version: 1.0\r\nPremain-Class: com.example.Agent\r\nAgent-Class: com.example.Agent\r\nShirudo-Agent-Version: 2\r\n\r\n"),
    ("no space after colon", b"Manifest-Version: 1.0\r\nPremain-Class:com.example.A\r\n\r\n"),
    ("tab after colon", b"Manifest-Version: 1.0\r\nPremain-Class:\tcom.example.A\r\n\r\n"),
    ("two spaces before value", b"Manifest-Version: 1.0\r\nPremain-Class:  com.example.A\r\n\r\n"),
    ("one space before value", b"Manifest-Version: 1.0\r\nPremain-Class: com.example.A\r\n\r\n"),
    ("continuation, ok", b"Manifest-Version: 1.0\r\nPremain-Class: com.example.\r\n Agent\r\n\r\n"),
    ("continuation, bare", b"Manifest-Version: 1.0\r\nPremain-Class: com.example.\r\nAgent\r\n\r\n"),
    ("attribute twice", b"Manifest-Version: 1.0\r\nPremain-Class: com.example.A\r\nPremain-Class: com.example.B\r\n\r\n"),
    ("affects ok", b"Manifest-Version: 1.0\r\nPremain-Class: A\r\nShirudo-Shield-Affects: ..17.0.14 21..21.0.6\r\n\r\n"),
    ("required true", b"Manifest-Version: 1.0\r\nPremain-Class: A\r\nShirudo-Shield-Required: true\r\n\r\n"),
    ("required false", b"Manifest-Version: 1.0\r\nPremain-Class: A\r\nShirudo-Shield-Required: false\r\n\r\n"),
    ("no premain at all", b"Manifest-Version: 1.0\r\nFoo: bar\r\n\r\n"),
    ("lf endings", b"Manifest-Version: 1.0\nPremain-Class: A\n\n"),
]


def main():
    tmp = tempfile.mkdtemp(prefix="jarprobe-")
    drv = os.path.join(tmp, "driver.c")
    exe = os.path.join(tmp, "driver")
    with open(drv, "w") as f:
        f.write(DRIVER)
    subprocess.check_call(["gcc", "-std=gnu11", "-O1", "-w",
                           "-I" + REPO + "/util", "-I" + REPO + "/include",
                           "-I" + REPO, "-o", exe, drv,
                           os.path.join(REPO, "util/jar.c"),
                           os.path.join(REPO, "util/string.c"),
                           os.path.join(HERE, "stubs.c"), "-lz"])
    jar = os.path.join(tmp, "a.zip")
    for label, body in CASES:
        build_manifest_zip(jar, body)
        r = subprocess.run([exe, jar], capture_output=True, text=True)
        print("%-24s %s" % (label, r.stdout.strip() or r.stderr.strip()))
    return 0


if __name__ == "__main__":
    sys.exit(main())