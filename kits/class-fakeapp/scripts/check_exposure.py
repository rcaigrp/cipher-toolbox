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
    if len(sys.argv) < 2:
        print('Usage: check_exposure.py <host1> [host2 ...]'); sys.exit(2)
    for h in sys.argv[1:]:
        s, notes = score(h)
        flag = 'SUSPICIOUS' if s >= 5 else ('review' if s >= 3 else 'ok')
        print(f'{flag:11} score={s:2}  {h}  {"; ".join(notes) if notes else "-"}')

if __name__ == '__main__':
    main()
