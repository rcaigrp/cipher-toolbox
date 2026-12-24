# class-rls-bypass — Row/Document-Level Security bypass in analytics engines

Defensive kit for the bug class behind:
- CVE-2026-140126 (Apache Pinot, lookup-join RLS bypass, fixed 1.6.1) — NVD-verified
- CVE-2026-139851 (Elasticsearch, transform migration drops DLS security headers, 6.5) — NVD-verified
- CVE-2026-141150 (Elasticsearch, PIT handle confusion, 5.3) — NVD-verified
- CVE-2025-48912 (Apache Superset, RLS bypass via sqlExpression, <4.1.2, 7.1) — NVD-verified
- CVE-2026-140125 (Apache Pinot GAPFILL) — named in feed and third-party trackers; **not in
  NVD/CVE.org as of 2026-12-19**, treat as unverified-pending.

## Files
- `FORESIGHT.md` — the pattern, variant analysis, early-warning signs, what to do now.
- `detection/detections.md` — Sigma rules (policy-drop on transform change, PIT/index
  mismatch, secondary-path reads without policy, rows-read anomaly), a Suricata rule for
  oversized PIT ids, and hunt queries (ES, Pinot, Superset, PostgreSQL views-over-RLS).
- `rls_inventory_check.py` — read-only exposure inventory checker. Reads a JSON inventory of
  your engines (declared secondary read paths, migration-diff yes/no, handle TTLs, RLS source)
  and flags known bypass patterns. No network, no scanning, nothing modified.
- `samples/inventory.example.json` — example inventory (fake data).
- `tests/test_check.py` — self-tests (plain unittest, stdlib only).

## Usage
```
python3 rls_inventory_check.py samples/inventory.example.json          # report, exit 0
python3 rls_inventory_check.py inventory.json --strict                 # exit 1 if any HIGH
python3 rls_inventory_check.py inventory.json --json                   # machine-readable
python3 -m unittest discover tests -v
```

## Design note
The checker is deliberately a checklist automator: it only reads a file you write by hand
from your own CMDB. It never connects to Elasticsearch/Pinot/Superset/anything. Class-wide
detection (behaviour: reads on paths that skip policy attachment) lives in
`detection/detections.md`.
