#!/usr/bin/env python3
"""Read-only heuristic exposure check: flag look-alike/download-style domains.
Does NOT contact the network. Just scores domains/URLs you pass on the command line."""
import re, sys

SUSPICIOUS_TLDS = {'zip','mov','cam','cfd','gq','tk','ml','ga','cf','xyz','top','icu','rest','quest','sbs','fun','live','buzz','top'}
BRAND = re.compile(r'(google|play|apple|microsoft|adobe|chrome|spotify|roblox|discord|whatsapp|netflix|amazon|paypal|binance|coinbase|steam|epicgames|roblox)', re.I)
DL = re.compile(r'(download|update|install|setup|free|app|apk|ipa|setup\.exe|installer)', re.I)

def score(host):
    host = host.lower().strip('.')
    host = re.sub(r'^(https?://)?(www\.)?', '', host).split('/')[0]
    parts = host.split('.')
    tld = parts[-1] if parts else ''
    labels = parts[:-1]
    hyphen = any('-' in l for l in labels)
    has_brand = bool(BRAND.search(host))
    has_dl = bool(DL.search(host))
    notes = []
    s = 0
    if tld in SUSPICIOUS_TLDS: s += 3; notes.append('suspicious TLD ' + tld)
    if hyphen: s += 2; notes.append('hyphenated label')
    if has_brand and has_dl: s += 4; notes.append('brand+download language')
    if len(labels) >= 3: s += 1; notes.append('deep subdomain')
    if len(host) > 40: s += 1; notes.append('long host')
    if len(parts[0]) <= 3 and len(parts) >= 2: s += 1; notes.append('short first label')
    return s, notes

def main():
    args = [a for a in sys.argv[1:] if a not in ('-h','--help')]
    if len(sys.argv) < 2 or any(a in ('-h','--help') for a in sys.argv[1:]) and not args:
        print('Usage: check_exposure.py [--help] <host1> [host2 ...]')
        print('Scores each host/URL for look-alike download-page traits. Read-only, no network.')
        sys.exit(0 if ('--help' in sys.argv or '-h' in sys.argv) else 2)
    for h in args:
        s, notes = score(h)
        flag = 'SUSPICIOUS' if s >= 5 else ('review' if s >= 3 else 'ok')
        print(f'{flag:11} score={s:2}  {h}  {"; ".join(notes) if notes else "-"}')

if __name__ == '__main__':
    main()
