# Kit: CISA KEV 2026-12-23 — Movable Type / Quantum CatDV (4 items)

Defensive detection + exposure check + dry-run mitigation for the four
vulnerabilities CISA added to the KEV catalog on 2026-12-23 (per THN,
2026-12-24 article):

| CVE | Product | Issue | Severity | KEV |
|---|---|---|---|---|
| CVE-2026-125615 | Movable Type / PowerCMS | Unauth OS command injection via install wizard `mt-wizard.cgi` | CVSS v4 9.3 (THN) | Yes |
| CVE-2026-144980 | Movable Type / PowerCMS | Observable discrepancy in Data API | CVSS v4 8.7 (THN); NVD says "Undergoing Analysis" | Yes |
| CVE-2026-156441 | Quantum CatDV Server < 10.8.1 | Missing auth → unauthenticated account creation (incl. admin) | CVSS 9.1 (THN); CWE-306 | Yes (added 2026-12-23, due 2026-12-26) |
| CVE-2026-156442 | Quantum CatDV Server < 10.8.1 | SQL injection (CWE-89), authenticated users | CVSS 7.7 HIGH (NVD) | Yes |

Related, same release trains (not KEV as far as the material shows):
CVE-2026-139968 (RCE via Listing Framework), CVE-2026-154040 (SQLi via
content-field listing), CVE-2026-150519 (string injection via password reset).

**Exploited in the wild:** CVE-2026-156441/-156442 (CVE records + KEV),
CVE-2026-125615 (Six Apart observed attacks, 2026-12-01 advisory),
CVE-2026-144980 (KEV). **No public PoC confirmed; no IOCs, hashes or
attribution published.** No confirmed file names/paths for the CatDV
"write files" leg.

## Who is exposed

- **Movable Type / PowerCMS ≤ 9.3.1 / 9.0.11 / 8.8.7** (and EOL installs back
  to 3.3, no vendor fix path). Fix: **9.3.3 / 9.0.13 / 8.8.9** (2026-12-22);
  the wizard fix alone is in 9.3.2 / 9.0.12 / 8.8.8 (2026-12-01).
- **Quantum CatDV Server < 10.8.1.** Fix: **10.8.1**. KEV due date
  2026-12-26 → patch or take offline today.

## Files

### `check_exposure.sh` — read-only, THIS machine only
Looks for Movable Type / PowerCMS artifacts (`mt-wizard.cgi`,
`mt-data-api.cgi`, `mt-config.cgi`) in common web roots, CatDV artifacts in
common install paths, web listeners on 80/443/8080, and matching dpkg/rpm
packages. Prints `[ok]/[!]/[i]` lines and a verdict; exit 0 = clean, 1 =
exposure. Changes nothing, touches no remote host.

### `mitigate.sh` — vendor-guidance hardening, DRY-RUN by default
- Moves `mt-wizard.cgi` out of web roots to a dated backup (Six Apart: the
  file is only needed during initial install). Only with `--apply`.
- Notes for `mt-data-api.cgi`: disable if unused (asks before moving under
  `--apply`) or allow-list `mt.cgi`/`mt-data-api.cgi` to trusted IPs in the
  web-server config (deliberate manual change, script prints the intent).
- Locates CatDV installs and prints the required actions: upgrade to 10.8.1
  or remove from the internet; there is **no vendor workaround** for the
  CatDV CVEs.
- Optional ufw allow-list stub for management IPs (warns about lockout).
Run plain for a dry run; `sudo bash mitigate.sh --apply` to change things.

### `rules/*.yml` — Sigma rules (web logs + Windows events)
- `mt_wizard_cgi_access.yml` — any request to `mt-wizard.cgi` (critical).
- `mt_data_api_access.yml` — `mt-data-api.cgi` access; tune with your
  integration allow-list.
- `catdv_sqli_request_patterns.yml` — SQLi metacharacters in CatDV request
  URIs (generic; baseline before enabling).
- `catdv_new_account_creation.yml` — Windows 4720/4732: unexpected accounts
  on CatDV hosts (the reported chain creates admin accounts).
- `catdv_file_write_by_server_process.yml` — Sysmon EventID 11: service
  account writing script/executable files (the "write files" leg).

Adapt logsource/field names to your SIEM before deploying; none of these
rules shipped with vendor test data.

### `rules/catdv_mt_kev.rules` — Suricata rules
Alerts on `mt-wizard.cgi` and `mt-data-api.cgi` requests, generic SQLi
patterns (sid 2026122304, baseline first), and an unauthenticated
account-creation probe pattern for CatDV (sid 2026122305, coarse — tune).
Plain HTTP only; TLS needs decryption or log-based rules instead.

### `memrules/catdv_mt_webshell.yar` — YARA
Behavioral rules for post-exploitation artifacts: `mt-wizard.cgi` +
command-execution strings, generic PHP/JSP web-shells (JSP one matters
because CatDV runs on the JVM), and files referencing `mt-wizard` plus shell
/download strings. Run over web roots and temp dirs:
`yara -r memrules/catdv_mt_webshell.yar /var/www /tmp`.

### `hunt.md` — hunt queries
Splunk SPL, MS KQL, grep/jq for: `mt-wizard.cgi` / `mt-data-api.cgi` access,
SQLi-class CatDV traffic, unexpected account creation (Windows 4720,
IdentityInfo, Linux `auth.log`), and service-account file writes since
2026-12-01. Includes what "compromised" looks like per source.

### `tests/` — self-tests
- `selftest.sh` — compiles/loads the rules and scripts (sigma-cli YAML parse,
  YARA compile + match against a synthetic benign/malicious fixture, bash
  syntax + dry-run of both scripts). Run: `bash tests/selftest.sh`.
- `test_suricata.sh` — functional test of `rules/catdv_mt_kev.rules`: builds
  a synthetic loopback-only pcap with `tests/make_test_pcap.py` and replays it
  with `suricata -r`, asserting the expected sids fire and the benign flows
  stay silent. Needs the `suricata` binary and sudo. Run:
  `sudo bash tests/test_suricata.sh`.
- `test_detection.sh` — proves the kit *detects* exposure rather than merely
  running: copies both scripts into a throwaway sandbox with the search roots
  rewritten, plants harmless placeholder MT/CatDV files, and asserts the
  exposure is flagged (exit 1), a clean sandbox stays silent (exit 0), and
  `mitigate.sh`'s dry-run leaves every file byte-identical while `--apply`
  only ever moves `mt-wizard.cgi` to a dated backup. Touches nothing outside
  the sandbox. Run: `bash tests/test_detection.sh`.

## Priority order for a team

1. **Today:** CatDV Server < 10.8.1 reachable from the internet → patch to
   10.8.1 or take offline (KEV due 2026-12-26). Then hunt unexpected admin
   accounts + service-account file writes.
2. **Today:** Movable Type/PowerCMS → upgrade to 9.3.3 / 9.0.13 / 8.8.9, or
   delete `mt-wizard.cgi` (and `mt-data-api.cgi` if unused) now.
3. **This week:** grep web logs for both script names across ALL installs
   including EOL ones; deploy the Sigma/Suricata rules; run the YARA pass
   over web roots.

## Caveats

- CVSS scores: CVE-2026-125615 (9.3, CWE-78) and CVE-2026-144980 (8.7,
  CWE-203) are confirmed against the official NVD/CVE records. KEV status
  of the three non-CatDV items is unconfirmed here (only CVE-2026-156441's
  KEV entry was verified); CVE-2026-156442's KEV entry likewise.
- The kit contains **no** exploit code, no scanner, no remote anything.
  Fixtures under `tests/` are synthetic and contain no credentials.
