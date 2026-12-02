#!/usr/bin/env python3
"""Sweep text/log files for indicators of compromise (IOCs).

Matches one or more indicator types (IPv4, IPv6, domain, URL, SHA-256/MD5/SHA-1,
plus arbitrary free-text substrings) against local files or stdin.
Read-only; never modifies files. Exit 0 = clean, 1 = matches found, 2 = error.
"""

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

SHA256 = re.compile(r'\b[0-9a-fA-F]{64}\b')
SHA1 = re.compile(r'\b[0-9a-fA-F]{40}\b')
MD5 = re.compile(r'\b[0-9a-fA-F]{32}\b')
URL = re.compile(r'https?://[^\s"\'<>]+', re.I)
DOMAIN = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b')


def load_indicators(path):
    """Return dict type -> set of indicators. Line format: '<type>:<value>' or plain value (type=auto)."""
    result = {'ip': set(), 'domain': set(), 'url': set(), 'hash': set(), 'text': set()}
    with Path(path).open(encoding='utf-8') as fh:
        for n, raw in enumerate(fh, 1):
            line = raw.partition('#')[0].strip()
            if not line:
                continue
            if ':' in line and line.split(':', 1)[0].lower() in ('ip', 'domain', 'url', 'hash', 'text'):
                typ, value = line.split(':', 1)
                typ = typ.lower()
                value = value.strip()
            else:
                typ, value = 'auto', line
            if not value:
                continue
            if typ == 'auto':
                typ = classify(value)
            if typ == 'hash':
                v = value.lower()
                if re.fullmatch(r'[0-9a-f]{64}', v) or re.fullmatch(r'[0-9a-f]{40}', v) or re.fullmatch(r'[0-9a-f]{32}', v):
                    result['hash'].add(v)
                else:
                    result['hash'].add(v)  # keep as-is; matcher will regex-check
            elif typ in result:
                result[typ].add(value.lower() if typ != 'ip' else value)
    return {k: v for k, v in result.items() if v}


def classify(value):
    v = value.lower()
    try:
        ipaddress.ip_address(v)
        return 'ip'
    except ValueError:
        pass
    if re.fullmatch(r'[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64}', v):
        return 'hash'
    if v.startswith('http://') or v.startswith('https://'):
        return 'url'
    if re.fullmatch(r'(?:[a-z0-9-]+\.)+[a-z]{2,}', v):
        return 'domain'
    return 'text'


def iter_files(paths):
    for p in paths:
        if p == '-':
            yield '<stdin>', sys.stdin
            continue
        p = Path(p)
        if p.is_dir():
            for f in sorted(p.rglob('*')):
                if f.is_file() and not f.is_symlink():
                    yield str(f), f.open(encoding='utf-8', errors='replace')
        else:
            yield str(p), p.open(encoding='utf-8', errors='replace')


def sweep_text(name, text, indicators, max_hits, hits):
    for ip in indicators.get('ip', set()):
        for m in re.finditer(re.escape(ip), text):
            line_no = text.count('\n', 0, m.start()) + 1
            hits.append({'file': name, 'line': line_no, 'type': 'ip', 'value': ip})
            if len(hits) >= max_hits: return
    for dom in indicators.get('domain', set()):
        pat = re.compile(r'\b' + re.escape(dom) + r'\b', re.I)
        for m in pat.finditer(text):
            line_no = text.count('\n', 0, m.start()) + 1
            hits.append({'file': name, 'line': line_no, 'type': 'domain', 'value': dom})
            if len(hits) >= max_hits: return
    for url in indicators.get('url', set()):
        for m in re.finditer(re.escape(url), text, re.I):
            line_no = text.count('\n', 0, m.start()) + 1
            hits.append({'file': name, 'line': line_no, 'type': 'url', 'value': url})
            if len(hits) >= max_hits: return
    for h in indicators.get('hash', set()):
        if len(h) == 64: pat = SHA256
        elif len(h) == 40: pat = SHA1
        elif len(h) == 32: pat = MD5
        else: pat = re.compile(re.escape(h), re.I)
        for m in pat.finditer(text):
            line_no = text.count('\n', 0, m.start()) + 1
            hits.append({'file': name, 'line': line_no, 'type': 'hash', 'value': m.group(0).lower()})
            if len(hits) >= max_hits: return
    for t in indicators.get('text', set()):
        for m in re.finditer(re.escape(t), text, re.I):
            line_no = text.count('\n', 0, m.start()) + 1
            hits.append({'file': name, 'line': line_no, 'type': 'text', 'value': t})
            if len(hits) >= max_hits: return


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('paths', nargs='+', help='files or directories to sweep (use "-" for stdin)')
    ap.add_argument('--indicators', required=True, type=Path, help='UTF-8 file: one indicator per line (optional "type:" prefix)')
    ap.add_argument('--json', action='store_true', help='JSON output')
    ap.add_argument('--max-hits', type=int, default=1000, help='cap reported hits')
    args = ap.parse_args()
    try:
        indicators = load_indicators(args.indicators)
    except (OSError, ValueError) as e:
        print(e, file=sys.stderr)
        return 2
    if not indicators:
        print(f'{args.indicators}: no indicators supplied', file=sys.stderr)
        return 2

    hits = []
    for name, fh in iter_files(args.paths):
        try:
            sweep_text(name, fh.read(), indicators, args.max_hits, hits)
        except OSError as e:
            print(e, file=sys.stderr)
        finally:
            fh.close()
        if len(hits) >= args.max_hits:
            break

    if args.json:
        print(json.dumps({'hits': hits, 'count': len(hits)}, indent=2))
    else:
        for h in hits:
            print(f"{h['file']}:{h['line']}  [{h['type']}]  {h['value']}")
        print(f'--- {len(hits)} hit(s)', file=sys.stderr)
    return 1 if hits else 0


if __name__ == '__main__':
    sys.exit(main())
