# Kit: class-mgmt-plane-exposure
# Class: RCE / auth-bypass in internet-facing management & admin planes (vCenter-class,
# NetScaler-class, backup-plane, OT consoles, AI-agent control planes).

## Files
- FORESIGHT.md — pattern, verified CVE history (NVD-checked), variant analysis, early warnings, do-now list.
- check_exposure.py — READ-ONLY: lists listening sockets, flags wildcard binds on known mgmt
  ports / mgmt services, world-readable secret files. Exit 1 = findings.
- mitigate_dryrun.py — prints the remediation plan; --apply only with I_KNOW=this_modifies_the_host.
- detections/
  - webserver_spawns_shell.yml (Sigma) — web/mgmt service spawning a shell (the RCE payoff behaviour).
  - mgmt_plane_persistence_writes.yml (Sigma) — mgmt-plane user writing cron/ssh/systemd/webroot.
  - mgmt_plane_exposure.rules (Suricata) — mgmt ports from outside admin net; endpoint probes; injection probes.
  - mgmt_plane_config_secrets.yar (YARA) — plaintext secrets in mgmt config exports/backups.
- hunt/hunt_queries.md — 5 SIEM/EDR hunt queries (co-location, wildcard binds, auth-failure bursts,
  new admin accounts, credential-store reads).
- tests/test_kit.py — 10 unittest cases (real sockets, dry-run safety, rule syntax).

## Test results (2026-12-16, this machine)
`python3 tests/test_kit.py` — Ran 10 tests: **OK (1 skipped)** (yara-python not installed here; YARA file syntax-reviewed by hand). `python3 check_exposure.py` ran clean on this host, exit 0.

## Verified CVE references (checked in NVD this session)
CVE-2014-6271 (KEV), CVE-2020-1472 (KEV), CVE-2021-21972 (KEV), CVE-2023-21554,
CVE-2023-4966 (KEV), CVE-2021-44228 (KEV), CVE-2026-153349 / CVE-2026-153405 (Tenda, 2026-12-16).