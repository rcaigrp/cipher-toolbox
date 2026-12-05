#!/usr/bin/env python3
"""KEV remediation deadline tracker.

Reads a local CISA KEV catalog JSON file and reports, per vulnerability,
how many days remain until its remediation due date (as of a reference date).
Purely read-only: no network, no writes.
"""

import argparse
import json
import sys
from datetime import date
from pathlib import Path


def parse_date(s):
    try:
        return date.fromisoformat(s.strip())
    except Exception as e:
        raise ValueError(f'bad date {s!r}: {e}')


def categorize(due, today, soon_days):
    delta = (due - today).days
    if delta < 0:
        cat = 'overdue'
    elif delta == 0:
        cat = 'due_today'
    elif delta <= soon_days:
        cat = 'due_soon'
    else:
        cat = 'upcoming'
    return delta, cat


def track(kev, today, soon_days):
    items = []
    for v in kev.get('vulnerabilities', []):
        cve = v.get('cveID', '<missing>')
        due_raw = v.get('dueDate')
        if not due_raw:
            items.append({'cveID': cve, 'product': v.get('product'),
                          'dueDate': None, 'days_remaining': None,
                          'category': 'no_due_date'})
            continue
        try:
            due = parse_date(due_raw)
        except ValueError:
            items.append({'cveID': cve, 'product': v.get('product'),
                          'dueDate': due_raw, 'days_remaining': None,
                          'category': 'bad_due_date'})
            continue
        delta, cat = categorize(due, today, soon_days)
        items.append({'cveID': cve,
                      'product': v.get('product'),
                      'vendor': v.get('vendorProject'),
                      'dueDate': due.isoformat(),
                      'days_remaining': delta,
                      'category': cat,
                      'requiredDate': v.get('requiredDate'),
                      'notes': v.get('notes')})
    cats = {c: [] for c in ('overdue', 'due_today', 'due_soon', 'upcoming',
                            'no_due_date', 'bad_due_date')}
    for it in items:
        cats.setdefault(it['category'], []).append(it)
    return items, cats


def main():
    ap = argparse.ArgumentParser(description='Track CISA KEV remediation due dates. Read-only.')
    ap.add_argument('--kev', required=True, help='Path to local CISA KEV JSON catalog')
    ap.add_argument('--date', help='Reference date YYYY-MM-DD (default: today)')
    ap.add_argument('--soon-days', type=int, default=14,
                    help='Window for "due_soon" in days (default 14)')
    ap.add_argument('--category', help='Only print items in this category')
    ap.add_argument('--json', action='store_true', help='Output JSON instead of table')
    args = ap.parse_args()

    try:
        kev = json.loads(Path(args.kev).read_text(encoding='utf-8'))
    except Exception as e:
        print(f'error: cannot read KEV file: {e}', file=sys.stderr)
        return 2

    try:
        today = parse_date(args.date) if args.date else date.today()
    except ValueError as e:
        print(f'error: {e}', file=sys.stderr)
        return 2

    items, cats = track(kev, today, args.soon_days)
    if args.category:
        items = [i for i in items if i['category'] == args.category]

    if args.json:
        print(json.dumps({'reference_date': today.isoformat(),
                          'soon_days': args.soon_days,
                          'counts': {k: len(v) for k, v in cats.items()},
                          'items': items}, indent=2))
        return 0

    print(f'KEV deadline tracker — reference date {today.isoformat()} '
          f'(soon window: {args.soon_days}d)')
    order = ['overdue', 'due_today', 'due_soon', 'upcoming', 'no_due_date', 'bad_due_date']
    for cat in order:
        group = [i for i in items if i['category'] == cat]
        if not group:
            continue
        group.sort(key=lambda i: (i['days_remaining'] is None, i['days_remaining']))
        print(f'\n[{cat.upper()}] {len(group)}')
        for it in group:
            dr = f'{it["days_remaining"]}d' if it['days_remaining'] is not None else 'n/a'
            print(f'  {it["cveID"]}  {it.get("vendor","")} {it.get("product","")}  due={it["dueDate"]}  {dr}')
    if not items:
        print('no matching items')
    return 0


if __name__ == '__main__':
    sys.exit(main())
