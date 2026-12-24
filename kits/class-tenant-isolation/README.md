# class-tenant-isolation

Static exposure check + detection pack for the **tenant-isolation (multi-tenancy)** bug
class: an app shares one datastore across customers and relies on the data layer — an ORM
filter, resolver, or discriminator — to scope every query. One code path that skips the
contract returns or mutates another tenant's data while the code "looks correct".
See `FORESIGHT.md` for the full class write-up (motivating CVEs, all verified against NVD).

## Files

- `check_exposure.py` — read-only static scanner (Python/Java/Kotlin/JS/TS/Ruby/Groovy).
  Flags fail-open resolvers, id-only fetches, uncleaned thread-local tenant context,
  reserved/sentinel tenant values (`DEFAULT`, `0`, …), convention-not-construction
  tenant filters, and cache keys without a tenant discriminator.
- `FORESIGHT.md` — the class: sub-shapes, CVE table, detection guidance.
- `detections/README.md` — what the behaviour-based detection rules hunt for.
- `detections/sigma-tenant-isolation.yml` — Sigma rules for app/DB audit logs.
- `detections/suricata-tenant-sentinel.rules` — Suricata rules for sentinel/cross-tenant HTTP.
- `detections/hunt-queries.md` — manual SQL/log hunt queries for latent exposure.
- `tests/` — self-test: `test_check_exposure.py` plus vulnerable/clean fixtures.

## Usage

    python3 check_exposure.py [DIRECTORY] [--format text|json] [--fail-on-findings]

Scans a directory (default: current directory). Exit 0 = no findings,
1 = findings reported, 2 = error (bad path). Test files are skipped.
The scanner is static and read-only: it never connects to a database or makes network calls.

## Tests

    python3 tests/test_check_exposure.py

15 assertions: vulnerable fixtures trigger the expected pattern ids (TIA-001/002/003/004),
the clean fixture produces zero findings (including a multi-line tenant-scoped query — no
false positives), non-tenant sentinel variables don't trip TIA-004, and exit codes are
0 / 1 (`--fail-on-findings`) / 2 (bad path).
