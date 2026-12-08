#!/usr/bin/env python3
"""
lint_suricata.py - structural lint for the Suricata rules in this kit.

WHY THIS EXISTS: `suricata -T` is the real syntax check, but the suricata package is not
available in this host's Debian 12 repositories (only `suricata-update` is), so the engine
itself cannot be run here. Rather than claim the rules are validated, this linter checks
what can be checked deterministically without the engine, and prints that it is not an
engine validation.

Checks performed
  1. every non-comment, non-blank line starts with a known rule action;
  2. balanced parentheses and quotes on each line; no tab characters;
  3. required options present: msg, sid (unique, in 32-bit range), rev;
  4. no option misspellings that make Suricata reject the rule, notably classtype
     (clastype / classstype are the common typos);
  5. no empty options (double semicolons), no unknown option keywords;
  6. pcre: fields compile as Python PCRE-compatible regexes.

Exit code: 0 if no errors, 1 if any error, 2 on usage error.

This is a linter, NOT an engine validation. Report results as such.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

VALID_ACTIONS = re.compile(r"^(alert|drop|reject|pass|log)\b")

KNOWN_OPTIONS = {
    "msg", "sid", "rev", "flow", "classtype", "reference", "content", "pcre",
    "http.content", "http.uri", "http.header", "http.stat_msg", "http.method",
    "http.user_agent", "http.raw_header", "dns.query", "dns.opcode", "tls.sni",
    "tls.subject", "tls.issuerdn", "dsize", "depth", "offset", "distance", "within",
    "nocase", "byte_test", "byte_jump", "isdataat", "threshold", "tag", "metadata",
    "prio", "flags", "ttl", "fragbits", "id", "seq", "ack", "window", "itp",
    "flowbits", "react", "bsize", "xbel", "sameip", "depth", "urilen", "hdrlen",
    "stream_size", "algold", "appid", "app_proto", "layer", "ip_proto",
}
# Option keywords that Suricata rejects outright - usually a typo.
MISSPELLINGS = {
    "clastype": "classtype",
    "classstype": "classtype",
    "clasttype": "classtype",
    "messege": "msg",
    "mesg": "msg",
    "content_type": "content",
    "http_uri": "http.uri",
    "dns_query": "dns.query",
}

RE_OPTION = re.compile(r"([A-Za-z][A-Za-z0-9_.\-]*)\s*(?::|\s)")
RE_PCRE = re.compile(r"pcre:\s*\"((?:\\.|[^\"\\])*)\"\s*;")
RE_SID = re.compile(r"\bsid\s*:\s*(\d+)\s*;")


def strip_comment(line: str) -> str:
    """Remove a trailing # comment, respecting double quotes."""
    out, in_q, i = [], False, 0
    while i < len(line):
        c = line[i]
        if c == "\\" and in_q and i + 1 < len(line):
            out.append(c)
            out.append(line[i + 1])
            i += 2
            continue
        if c == '"':
            in_q = not in_q
        if c == "#" and not in_q:
            break
        out.append(c)
        i += 1
    return "".join(out)


def split_options(body: str) -> tuple[list[str], list[str]]:
    """Split a rule body on ';' at paren depth 0; report unbalanced quotes."""
    parts, depth, in_q, buf = [], 0, False, []
    i = 0
    while i < len(body):
        c = body[i]
        if c == "\\" and in_q and i + 1 < len(body):
            buf.append(c)
            buf.append(body[i + 1])
            i += 2
            continue
        if c == '"':
            in_q = not in_q
        if not in_q and depth == 0:
            if c == ";":
                parts.append("".join(buf).strip())
                buf = []
                i += 1
                continue
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
        buf.append(c)
        i += 1
    if "".join(buf).strip():
        parts.append("".join(buf).strip())
    return parts, ([] if not in_q else ["unterminated double quote in rule body"])


def lint_line(lineno: int, raw: str) -> list[str]:
    errs: list[str] = []
    line = strip_comment(raw).strip()
    if not line:
        return errs
    if "\t" in raw:
        errs.append(f"line {lineno}: tab character in rule line")
    if not VALID_ACTIONS.match(line):
        errs.append(f"line {lineno}: rule does not start with a known action: {line[:40]!r}")
    if line.count("(") != line.count(")"):
        errs.append(
            f"line {lineno}: unbalanced parentheses ({line.count('(')} open, {line.count(')')} close)"
        )
    if line.count('"') % 2 != 0:
        errs.append(f"line {lineno}: odd number of double quotes")
    m = re.search(r"\((.*)\)\s*$", line)
    if not m:
        errs.append(f"line {lineno}: no closing parenthesised option block")
        return errs

    body = m.group(1)
    opts, extra = split_options(body)
    errs.extend(f"line {lineno}: {e}" for e in extra)

    seen: set[str] = set()
    for opt in opts:
        if not opt:
            errs.append(f"line {lineno}: empty option (double semicolon?)")
            continue
        mm = RE_OPTION.match(opt)
        key = mm.group(1).lower() if mm else opt.lower()
        if key in MISSPELLINGS:
            errs.append(
                f"line {lineno}: misspelled option {key!r} - Suricata rejects the rule; "
                f"use {MISSPELLINGS[key]!r}"
            )
        elif key not in KNOWN_OPTIONS and not key.startswith(("alert_", "stream", "app_proto")):
            errs.append(f"line {lineno}: unknown option {key!r} - verify against your Suricata version")
        seen.add(key)

    for req in ("msg", "sid", "rev"):
        if req not in seen:
            errs.append(f"line {lineno}: required option {req!r} is missing")

    sids = RE_SID.findall(body)
    if sids:
        if not sids[0].isdigit():
            errs.append(f"line {lineno}: sid is not an integer: {sids[0]!r}")
        elif not (1 <= int(sids[0]) < 2**32):
            errs.append(f"line {lineno}: sid out of 32-bit range: {sids[0]}")

    for pat in RE_PCRE.findall(body):
        try:
            re.compile(pat)
        except re.error as exc:
            errs.append(f"line {lineno}: pcre does not compile: {exc}")

    return errs


def read_lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8", errors="replace").splitlines()


def main() -> int:
    ap = argparse.ArgumentParser(description="Structural lint for Suricata rule files.")
    ap.add_argument("rules", nargs="+", type=Path, help="Suricata .rules files")
    ap.add_argument("-q", "--quiet", action="store_true")
    args = ap.parse_args()

    errors: list[str] = []
    total = alerts = 0
    sid_locs: dict[int, list[str]] = {}

    for path in args.rules:
        if not path.is_file():
            print(f"ERROR: {path}: not a file", file=sys.stderr)
            return 2
        for lineno, raw in enumerate(read_lines(path), 1):
            total += 1
            errors.extend(lint_line(lineno, raw))
            cleaned = strip_comment(raw).strip()
            if cleaned.startswith("alert "):
                alerts += 1
            for sid in RE_SID.findall(cleaned):
                sid_locs.setdefault(int(sid), []).append(f"{path.name}:{lineno}")

    for sid, locs in sid_locs.items():
        if len(locs) > 1:
            errors.append(f"duplicate sid {sid} on {', '.join(locs)}")

    for e in errors:
        print(f"ERROR: {e}")
    if not args.quiet:
        print(f"\nscanned {total} lines, {alerts} alert rules, {len(sid_locs)} distinct sids")
    if errors:
        print(f"lint FAILED with {len(errors)} error(s)")
        return 1
    print("lint OK (structural only - this is NOT a `suricata -T` engine validation)")
    return 0


if __name__ == "__main__":
    sys.exit(main())