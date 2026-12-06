#!/usr/bin/env python3
"""Diff two CISA KEV catalog snapshots.

Reports newly added entries, entries whose metadata changed (dueDate, ransomware
flag, notes), and entries removed, and optionally overlaps with a local software
inventory (vendor:product:version lines).

No network access. Safe, read-only.
"""

import argparse
import json
import sys
from pathlib import Path

KEYS = ("cveID", "vendorProject", "product", "vulnerabilityName", "dateAdded",
        "dueDate", "knownRansomwareCampaignUse", "notes")


def load(path):
    with Path(path).open(encoding='utf-8') as fh:
        data = json.load(fh)
    vulns = data.get('vulnerabilities') if isinstance(data, dict) else None
    if not isinstance(vulns, list):
        raise ValueError(f'{path}: expected object with a "vulnerabilities" array')
    out = {}
    for item in vulns:
        if not isinstance(item, dict) or not item.get('cveID'):
            continue
        out[item['cveID']] = item
    return out


def read_inventory(path):
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = [p.strip() for p in line.split(':') if p.strip()]
        if len(parts) >= 2:
            yield parts[-2], parts[-1]  # product, version (ignore vendor)


def changed(old, new):
    out = {}
    for k in KEYS:
        if old.get(k) != new.get(k):
            out[k] = (old.get(k), new.get(k))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--old', required=True, help='previous KEV JSON snapshot')
    ap.add_argument('--new', required=True, help='newer KEV JSON snapshot')
    ap.add_argument('--inventory', help='optional inventory file (product:version lines)')
    ap.add_argument('--json', action='store_true', help='print machine-readable JSON')
    args = ap.parse_args()

    try:
        old, new = load(args.old), load(args.new)
    except (ValueError, OSError, json.JSONDecodeError) as e:
        print(f'error: {e}', file=sys.stderr)
        return 2

    added = sorted(set(new) - set(old))
    removed = sorted(set(old) - set(new))
    modified = {c: changed(old[c], new[c]) for c in sorted(set(old) & set(new))
                if changed(old[c], new[c])}

    inventory_hits = []
    if args.inventory:
        wanted = set()
        for product, _version in read_inventory(args.inventory):
            wanted.add(product.casefold())
        for cve in added + list(modified):
            prod = (new[cve].get('product') or '').casefold()
            if prod and any(p in prod for p in wanted):
                inventory_hits.append({'cveID': cve, 'product': new[cve].get('product')})

    report = {'added': added, 'removed': removed, 'modified': modified,
              'inventory_hits': inventory_hits}

    if args.json:
        print(json.dumps(report, indent=2, default=str))
        return 0

    print(f'added:   {len(added)}')
    for c in added:
        print(f'  + {c}  {new[c].get("vendorProject")} / {new[c].get("product")}  due {new[c].get("dueDate")}')
    print(f'removed: {len(removed)}')
    for c in removed:
        print(f'  - {c}  {old[c].get("product")}')
    print(f'modified: {len(modified)}')
    for c, diff in modified.items():
        print(f'  ~ {c}  {diff}')
    if args.inventory:
        print(f'inventory hits: {len(inventory_hits)}')
        for h in inventory_hits:
            print(f'  ? {h["cveID"]}  {h["product"]}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
