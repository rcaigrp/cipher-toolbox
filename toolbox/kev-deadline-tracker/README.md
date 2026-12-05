# KEV Deadline Tracker

Read-only tracker for CISA Known Exploited Vulnerabilities remediation due dates.

## Purpose
The CISA KEV catalog ships with a `dueDate` per entry (the remediation deadline).
Teams often lose track of these. This tool reads a local KEV JSON catalog and
buckets entries into overdue / due_today / due_soon / upcoming / no_due_date /
bad_due_date relative to a reference date.

## Install
Python 3.7+, standard library only. No network access.

## Usage
```
python3 kev_deadline_tracker.py --kev kev.json [--date YYYY-MM-DD] [--soon-days 14]
                                 [--category overdue|due_today|due_soon|upcoming|no_due_date|bad_due_date]
                                 [--json]
```
Defaults reference date = today. Exit 2 on unreadable/bad input; exit 0 otherwise.

## Example
```
python3 kev_deadline_tracker.py --kev test_kev.json --date 2026-12-04
```

## Test
`python3 test_kev_deadline_tracker.py` (uses test_kev.json, no network).

## Notes
- Missing/malformed dueDates are reported, never hidden.
- Read-only; no writes, no network.
