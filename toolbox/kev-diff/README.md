# KEV Diff

Diff two CISA KEV (Known Exploited Vulnerabilities) JSON catalog snapshots. Reports
new entries, removed entries, modified metadata (dueDate, ransomware flag, notes),
and optionally overlaps with a local software inventory (`vendor:product:version` lines).

## Install
Python 3.7+, standard library only. No network access.

## Usage
```
python3 kev_diff.py --old old.json --new new.json [--inventory inventory.txt] [--json]
```
Exit 0 on success; exit 2 on bad input. Read-only.

## Examples
```
python3 kev_diff.py --old kev-12-05.json --new kev-12-06.json --inventory inventory.txt
```

## Test
```
bash test.sh
```
