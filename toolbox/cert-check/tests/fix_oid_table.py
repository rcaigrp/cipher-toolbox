#!/usr/bin/env python3
"""One-shot repair of certcheck.OID_SIG (regression test for it: test_certcheck.py).

The signature-algorithm OID -> name table in certcheck.py drifted: the
1.2.840.113549.1.1.x block lost the RSASSA-PSS and sha224WithRSAEncryption
entries, shifting every following key by one so an MD5 cert (.4) was reported
as md2WithRSAEncryption, SHA-1 (.5) as RSASSA-PSS, SHA-256 (.11) as
sha384, and sha224 (.14) as unknown.  A shifted table mislabels weak certs --
exactly what the tool exists to catch.

This script rewrites the 1.2.840.113549.1.1.x block in place with the
authoritative names (verified against `openssl asn1parse`) and leaves every
other line of certcheck.py untouched.  It is idempotent: run it again and it
changes nothing.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

# oid -> name, verified against `openssl asn1parse` on real fixtures.
CORRECT = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.2": "md2WithRSAEncryption",
    "1.2.840.113549.1.1.3": "md4WithRSAEncryption",
    "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
    # other arcs the table legitimately covers (name must match the .4 entry above)
    "1.3.14.3.2.3": "md5WithRSAEncryption",
    "1.2.840.10045.4.1": "ecdsa-with-SHA1",
    "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
    "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
    "1.3.101.112": "ED25519",
    "1.3.101.113": "ED448",
}

MARKER_START = "OID_SIG = {"
MARKER_END = "}"


def fix_source(text: str) -> tuple[str, list[str]]:
    """Return (new_text, changes). Only lines inside the OID_SIG literal are touched."""
    start = text.find(MARKER_START)
    if start < 0:
        raise SystemExit("cannot find 'OID_SIG = {' in certcheck.py")
    end = text.find("\n}", start)
    if end < 0:
        raise SystemExit("cannot find end of OID_SIG literal")
    head, block, tail = text[:start], text[start:end], text[end:]

    changes: list[str] = []
    out_lines: list[str] = []
    for line in block.splitlines():
        stripped = line.strip()
        if stripped.startswith('"') and '": "' in stripped:
            oid = stripped.split('"')[1]
            name = stripped.split('": "')[1].rstrip('",')
            if oid in CORRECT and name != CORRECT[oid]:
                indent = line[: len(line) - len(line.lstrip())]
                new_line = f'{indent}"{oid}": "{CORRECT[oid]}",'
                changes.append(f"{oid}: {name!r} -> {CORRECT[oid]!r}")
                out_lines.append(new_line)
                continue
            if oid not in CORRECT:
                raise SystemExit(f"unexpected OID in OID_SIG block: {oid} -- refusing to guess")
        out_lines.append(line)

    # Any correct entry that went missing entirely (the PSS/sha224 drift)?
    present = {ln.strip().split('"')[1] for ln in out_lines if ln.strip().startswith('"')}
    for oid, name in CORRECT.items():
        if oid not in present:
            changes.append(f"missing {oid}: + {name!r}")
            # insert after the numerically-previous 1.1.x entry, or at block start
            idx = None
            nums = [int(o.rsplit(".", 1)[1]) for o in present if o.startswith("1.2.840.113549.1.1.")] if oid.startswith("1.2.840.113549.1.1.") else []
            target = max((n for n in nums if n < int(oid.rsplit(".", 1)[1])), default=None)
            for i, ln in enumerate(out_lines):
                if target is not None and f'"1.2.840.113549.1.1.{target}"' in ln:
                    idx = i + 1
                    break
            if idx is None:
                for i, ln in enumerate(out_lines):
                    if ln.strip().startswith('"1.2.840.113549.1.1.'):
                        idx = i
                        break
            new_line = f'    "{oid}": "{name}",'
            if idx is None:
                out_lines.insert(1, new_line)
            else:
                out_lines.insert(idx, new_line)

    return head + "\n".join(out_lines) + tail, changes


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "certcheck",
        nargs="?",
        default=str(Path(__file__).resolve().parent.parent / "certcheck.py"),
        help="path to certcheck.py (default: the sibling copy)",
    )
    ap.add_argument("--check", action="store_true", help="report drift, change nothing, exit 1 if drifted")
    args = ap.parse_args()

    path = Path(args.certcheck)
    text = path.read_text()
    new_text, changes = fix_source(text)

    if not changes:
        print(f"{path}: OID_SIG block already correct")
        return 0
    for ch in changes:
        print(f"{path}: {ch}")
    if args.check:
        print("--check: not writing")
        return 1
    path.write_text(new_text)
    print(f"{path}: repaired ({len(changes)} change(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())