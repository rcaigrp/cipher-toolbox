# TeamViewer CVE-2026-125690 — Defensive Kit

Threat: CVSS 10.0 critical chain in TeamViewer Remote / Tensor / ONE (unauthenticated RCE),
fixed versions published by TeamViewer (TV-2026-1017, 2026-12-07, NVD status "Received", not
known exploited). Details withheld by vendor; no public PoC. This kit helps a defending team
find and harden affected systems today.

## Files
- `check_exposure.sh` / `check_exposure.py`: READ-ONLY scan of THIS machine. Lists installed
  TeamViewer packages, running services, listening ports (5938/443) and prints a verdict.
  Usage: `bash check_exposure.sh` (or `python3 check_exposure.py`).
- `mitigate.sh`: hardening steps from vendor guidance. DRY-RUN by default (prints what it
  would change); pass `--apply` to actually stop the service and block the port.
- `rules/sigma/*.yml`: Sigma rules for log-based detection (TeamViewer install/update events,
  service start/stop on non-standard ports).
- `rules/yara/*.yar`: YARA heuristic for files that look like TeamViewer payloads/installers.
  Low-confidence, triage-only.
- `rules/suricata/*.rules`: Suricata/Snort signature on TeamViewer traffic (port 5938 /
  known TeamViewer hostname patterns) for network monitoring.
- `hunt.md`: copy-paste hunt queries (grep/jq, KQL, Splunk SPL) to find affected hosts and
  suspicious TeamViewer activity.

## Rules and evidence
No vendor IOCs exist (details withheld). Detection is therefore generic/behavioral, not
signature-perfect. Validate against your own fleet before relying on it.

## Tests
- `tests/run_tests.sh`: small smoke tests (help exits, valid exit codes, dry-run). Run: `bash tests/run_tests.sh`.
