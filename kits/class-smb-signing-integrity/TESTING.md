# Testing — class-smb-signing-integrity kit

All checks run on this lab computer (2026-12-24, re-verified 2026-12-24). Nothing here
touches other machines; nothing in this kit connects to port 445.

## Run the whole suite

```
sh tests/run_tests.sh
```

Result on this machine: **passed: 10  failed: 0**, suite exit 0. The suite covers the
individual checks listed below plus `--help` / bad-argument handling.

## check_exposure.py (read-only)

- `--help` → usage text, exit 0. Unknown argument → usage error, exit 2.
- Clean run (no Samba, no listeners on this host): exit 0, prints `[ok] No findings`.
- Fake old Samba (`tests/fakebin_old/smbd` printing `Version 4.17.5` on PATH): exit 1,
  `[high] Samba version 4.17.5 is below the patched versions (4.25.3, 4.24.10, 4.23.14)...`.
- Fake patched Samba (`tests/fakebin/smbd`, `Version 4.25.3`): exit 0, no finding.
- Fixtures via the `--conf PATH` option (the config path is a parameter; no forked copy):
  - `tests/fakeetc/smb.conf` (`server signing = auto`, `server min protocol = NT1`)
    → exit 1, `[high] server signing is 'auto'...` and `[medium] server min protocol = nt1...`.
  - `tests/fakeetc/smb_hardened.conf` (`server signing = required`, `min protocol = SMB3`)
    → exit 0, `[info] ... server signing = required`.
- CVE numbers cited by the script and docs (CVE-2026-126983, CVE-2020-1472,
  CVE-2021-36942, CVE-2022-37967, CVE-2025-33073) were all confirmed to exist in the
  CVE registry tool; CVE-2020-1472 is CISA KEV (added 2021-11-03), NVD CVSS 5.5.

## detections/class-smb-signing.rules

`suricata -T -c /etc/suricata/suricata.yaml -S detections/class-smb-signing.rules`
(Suricata 7.0.10): "Configuration provided was successfully loaded. Exiting.", exit 0.

## detections/class-smb-signing.yml

Parses with PyYAML `safe_load_all`: 4 documents, each with an `id` and a `title`.
Sigma semantics are not machine-verified — field names are templates to map to your
collector, and the `filter_known_dc` allowlist is an example, noted in the file and README.

## Research provenance

- CVE-2026-126983 record: looked up via the CVE registry tool (CVE.org, published
  2026-12-11, assigner redhat; affected: Samba, RHEL 10 and RHEL 10 EUS packages;
  references RHSA-2026:119884/119885/119886/121098).