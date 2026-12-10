# Kit: iNetVu 7715 — unauthenticated remote antenna/RF control

Defensive kit for the C-COM Satellite Systems iNetVu 7715 ACU (antenna control
unit) vulnerability cluster, fixed in firmware **9.11.1.1** (released
2026-02-11 per the advisory).

## The threat (confirmed facts)

Four CVEs against iNetVu 7715 firmware < 9.11.1.1, published to NVD/CVE.org
2026-12-09 (research published ~2026-08-05 by Arslan Mahmood and Basil
Abdulrahman, Saudi Aramco; no public PoC; not in CISA KEV):

| CVE | CVSS | Class | What it allows |
|---|---|---|---|
| CVE-2026-148947 | 9.2 CRITICAL | CWE-287/488 | Web UI keeps ONE global admin session: while any admin is logged in, any host reaching the UI gets the admin session (takeover, password change, lockout) |
| CVE-2026-148948 | 8.8 HIGH | CWE-306 | Antenna/RF control functions with NO authentication: stow, deploy, move, test sweeps, **transmit enable** (uncontrolled RF) |
| CVE-2026-149026 | 8.2 HIGH | CWE-598 | Login/password change sends the password as a GET query param over plaintext HTTP |
| CVE-2026-148949 | 7.2 HIGH | CWE-352 | No anti-CSRF on state-changing requests |
| ~~CVE-2026-148950~~ | — | — | **Does not exist.** Checked against NVD and CVE.org 2026-12-10: no such record. An earlier draft of this kit listed it as "exists per NVD"; that was wrong and the row is kept only as a correction. |

Records: https://nvd.nist.gov/vuln/detail/CVE-2026-148948 (and siblings),
advisory repo: https://github.com/Basil2077/inetvu-7715-advisory.
Note: the CVE tool shows `known_exploited: false` for these records.

## Who is exposed

Every iNetVu 7715 ACU on firmware **before 9.11.1.1** whose management
interface (plaintext HTTP, TCP 80) is reachable by anyone beyond designated
admins — including over untrusted/corporate networks, site LANs with broad
routing, or anything internet-facing. Satellite operators, energy/mining/
maritime sites, and any VSAT estate using these ACUs. Firmware is not publicly
downloadable: obtain it through C-COM support (knowledge-base login).

## Fix first

1. Inventory every ACU; version-check against 9.11.1.1; patch via C-COM support.
2. Restrict management access to a dedicated mgmt segment + designated admin hosts.
3. Until patched: never manage over untrusted networks (plaintext HTTP +
   passwords in URLs); rotate admin passwords after any confirmed exposure.

## Files

### `detection/inetvu_acu_logs.yml` — Sigma rules
Two rules: passwords in GET query strings (CVE-2026-149026 class) + antenna/RF
control verbs from non-mgmt sources (CVE-2026-148948 class); plus a session-
reuse anomaly template for CVE-2026-148947. Field names are generic
(`cs-*`); map to your ECS/ASM before deploying. Validated: parses with
pySigma and converts to Splunk SPL and Kusto KQL (see Testing below).

### `detection/inetvu_acu_control.rules` — Suricata/Snort
Three active rules (sid 1071501–1071503): password-in-GET-query, and
antenna/RF control verbs via GET and POST from `$EXTERNAL_NET`. Behaviour
classes, not signatures — the advisory names no endpoints. Tune to your pcap.
The CVE-2026-148947 session-hijack pattern is deliberately NOT a Suricata
rule (multi-flow correlation; do it in the SIEM — see hunt.md §3).

### `detection/inetvu_acu_triage.yar` — YARA
Three identification/triage rules for inventory: recognises iNetVu 7715
firmware images/web assets, flags version markers below 9.11.1.1, and flags
captured plaintext-HTTP login responses confirming exposure. These are for
firmware/images/captures you already own — not for scanning anyone.

### `hunt.md` — hunt queries
Splunk SPL, KQL, jq/grep/zeek-cut queries for: passwords in URLs, control
verbs from off-segment hosts, global-session reuse, endpoint inventory.
The jq queries were tested against `tests/sample_httpd.log`.

### `check_exposure.sh` — read-only local exposure check
Checks THIS machine only (no scanning, no remote contact): web/mgmt ports
bound to external interfaces, iNetVu/C-COM files & packages, firmware version
markers, firewall posture, hosts-file hints. Exit 0 = clean, 1 = findings.

### `mitigate.sh` — hardening, DRY-RUN by default
Prints the hardening plan (patch via vendor, iptables blocks toward ACU
subnets, credential rotation, log review). Changes nothing without
`--apply`, and even with `--apply` only touches THIS host's firewall — it
never contacts or reconfigures an ACU. Example ACU subnets in the script are
placeholders — edit before use.

### `test_rules.py` — validation harness
Parses the Sigma YAML, converts to SPL + KQL, compiles and runs the YARA rules
against synthetic positive/benign/patched test files, and lints the Suricata
rules structurally.

### `tests/sample_httpd.log` — test fixture
Synthetic HTTP log (fake credentials in a fake path) exercising the jq hunts.

## Testing (on this Debian 12 host, 2026-12-09/10)

- `test_rules.py`: **ALL PASS** (exit 0) — 2 Sigma rules parse + convert to
  Splunk (314/53 chars) and Kusto (533/71 chars); YARA compiles, matches a
  synthetic ACU blob, ignores a benign file, and does NOT flag a patched
  9.11.1.1 image; Suricata lint OK (3 rules, sids in local range, balanced
  syntax).
- `check_exposure.sh`: runs clean on this host (exit 0); positive test with a
  planted marker file produced the expected WARN and exit 1.
- `mitigate.sh`: dry-run verified (exit 0, prints only). `--apply` not run:
  this host has no iptables and the example subnets are placeholders.
- jq hunt queries: tested against `tests/sample_httpd.log` — password-in-URL
  and control-verb queries each returned exactly the expected lines.
- Conversion is asserted on the *converted query text*, not just "non-empty":
  two pySigma 2.4.0 rendering defects were found and are fixed in the harness
  (see "Backend fixes" below). Both fixes were verified by re-running the tests
  with the fix removed — each assertion then fails (exit 1).
- Limitation stated plainly: **full `suricata -T` config test was NOT
  possible** — no suricata package is available on this host (apt has no
  candidate). Rules were structurally linted only; validate on your IDS before
  production. Sigma→SPL/KQL conversion used pySigma 2.4.0 backends; the
  sigma-cli plugin autodiscovery on this host is broken (azuremonitor import
  error), so conversion was done via the library API.

## Dependencies / how to run the tests

`test_rules.py` needs pySigma + the Splunk/Kusto backends + yara-python. On this
host that environment is the shared venv at `~/bots/cipher/sigma_env`
(pysigma 2.4.0, pysigma_backend_splunk 3.1.0, pysigma_backend_kusto 0.4.5,
yara-python). Run it as:

```bash
~/bots/cipher/sigma_env/bin/python test_rules.py     # exit 0 == ALL PASS
```

A bare `python3 test_rules.py` fails with `ModuleNotFoundError: No module named
'sigma'` — that is the environment, not the kit. To rebuild elsewhere:

```bash
uv venv sigma_env && uv pip install pysigma pysigma-backend-splunk \
    pysigma-backend-kusto yara-python
```

## Backend fixes (pySigma 2.4.0 rendering defects)

`test_rules.py` converts the rules through two small backend subclasses. They
exist because stock pySigma 2.4.0 emits queries that are wrong or unparseable,
and a rule that silently fails in the SIEM is worse than no rule:

1. **Splunk `|cidr` became an equality match.** Stock
   `cidr_expression = '{field}="{value}"'` turns `src_ip|cidr: 10.0.0.0/8` into
   `src_ip="10.0.0.0/8"` — a string compare against a network literal that never
   matches a log line, so the management-segment exclusion silently stops
   excluding anything. Fixed with
   `cidr_expression = 'cidrmatch("{value}", {field})'`.
2. **Kusto field names were double-quoted.** The backend quotes with `'` and
   escapes with a backslash (KQL has no backslash escapes); in a multi-value OR
   branch the field is quoted twice — `'cs-uri-query'` becomes `''cs-uri-query''`
   — a syntax error that kills the whole query. Fixed by quoting with backticks
   (KQL's real identifier quote) and quoting idempotently.

Both are asserted in `test_sigma()`; remove either fix and the tests fail.

## Status

Defensive only. No exploit code, no scanning, no credentials, no contact with
any device. Unknowns: exact endpoint names/params
(not public); exploitation in the wild (no evidence either way — records show
`known_exploited: false`).
