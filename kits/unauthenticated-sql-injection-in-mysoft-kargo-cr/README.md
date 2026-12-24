# Kit: Mysoft Kargo CRM SQL injection family (CVE-2026-19235 / CVE-2026-19236)

**Threat:** unauthenticated SQL injection in Mysoft Dijital Dönüşüm A.Ş. **Kargo CRM**,
versions **03.045 up to before 04.0268** — CVE-2026-19235, CVSS **9.8** (NVD).
Companion: CVE-2026-19236 (CVSS 8.8), an **authenticated** SQL injection in the same
product escalating to **OS command execution**, affecting 03.045 up to before 04.0266.
Both published via TR-CERT / Turkey's Siber Security Presidency (USOM) advisories
TR-26-1808 and TR-26-1796 in late Dec 2026. No public PoC and no confirmed
in-the-wild exploitation at time of writing (CISA SSVC for 19236: exploitation
"none"; not in CISA KEV).

**Fix:** upgrade to **04.0268 or later**. Do not stop at 04.0266 — that only fixes
19236; 19235 needs 04.0268.

**Sources (verified via NVD/CVE record lookups):**
- https://nvd.nist.gov/vuln/detail/CVE-2026-19235
- https://nvd.nist.gov/vuln/detail/CVE-2026-19236
- https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1808
- https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1796

## Who is exposed
Any Kargo CRM instance between version 03.045 and 04.0267, especially instances
reachable from the internet (the injection is unauthenticated). Unknown exposure
scope — no vendor install-base data in the advisories. If you run or operate
Kargo CRM anywhere, assume reachable until proven otherwise.

## Files

### `detection/sigma_kargo_crm_sqli_logs.yml`
Sigma rule: SQLi-looking strings (UNION SELECT, tautologies, SLEEP/BENCHMARK/
WAITFOR/PG_SLEEP, quote-comment truncation, xp_cmdshell) in web access logs.
Generic — works for any web stack; map field names to your pipeline.
Convert with `sigma convert -t <backend> -d detection/ <rule>.yml`.

### `detection/sigma_kargo_crm_sqli_db_errors.yml`
Sigma rule: database/framework error text that follows injection probes
(unclosed quotation mark, SQLSTATE, ODBC/OLE DB errors). Correlate with the
request's auth state.

### `detection/sigma_kargo_crm_sqli_to_command_exec.yml`
Sigma rule for the CVE-2026-19236 escalation: a web/DB service account spawning
shells or LOLBins (cmd.exe, powershell, bash, certutil, bitsadmin, ...).
Sysmon EventCode 1 / process_creation category.

### `detection/kargo_crm_sqli.rules`
Suricata rules (SIDs 20261235–20261247): UNION SELECT (plain + URL-encoded),
comment truncation, tautologies, time-based delay functions, xp_cmdshell in URI
and POST body, stacked queries, information_schema access. Generic SQLi
signatures — **deploy in alert-only first**, they can FP on apps passing SQL
keywords in legitimate parameters. No exploit payloads; detection literals only.

### `hunt.md`
Hunting queries: Splunk SPL (pre-auth probes, DB-error bursts, time-based blind
SQLi, post-SQLi shell spawns, xp_cmdshell audit), Microsoft KQL (Defender/Sentinel
process events, URL table, persistence), and plain grep/jq one-host versions.
Includes what "clean after patching" looks like and what to do if pre-patch hits exist.

### `check_exposure.sh`
Read-only checker for THIS machine: locates a Kargo CRM install (paths/processes),
extracts a version string and compares it against 04.0266/04.0268, lists local
listening services, and checks web-server configs for Kargo references.
Exit codes: 0 = not found/fine, 1 = vulnerable version, 2 = found but version
unknown (treat as vulnerable).

### `mitigate.py`
Hardening/workaround steps, **dry-run by default**: prints iptables allowlist
rules for the web ports, prints DBA SQL to disable xp_cmdshell/Ole Automation and
apply least privilege (never executes SQL), scans local web logs for SQLi patterns
(read-only), and prints ModSecurity CRS enablement notes. Changes only happen with
`--apply` (`--allow` sets the CIDR allowlist).

### `samples/sample_log_lines.txt`
Benign sample log lines used to test the Sigma rules and grep queries locally.
Contains SQLi-looking strings for matching tests only — not exploit code.

### `test_kit.sh`
Runs every check in the kit on THIS machine (defensive only):
- runs `check_exposure.sh` and `mitigate.py` (dry-run and `--apply --allow`), checks output banners;
- compiles each Sigma rule with `sigma-cli` for splunk/esql/loki backends;
- compiles the YARA rules with `yara-python` and matches them against throwaway samples in /tmp;
- syntax-checks the Suricata rules with `suricata -T`;
- exercises the grep/jq one-liners from `hunt.md` against `samples/`.
Exit code 0 = all checks passed. Requires a Python venv with `sigma-cli`,
`yara-python` (see the kit's `.venv`, or reinstall with `uv venv && uv pip install sigma-cli yara-python`)
and the `suricata` binary for section 5 (skipped with a FAIL note if absent).

## Suggested order of work
1. `./check_exposure.sh` on every host that could run Kargo CRM.
2. Patch to 04.0268+; until then `python3 mitigate.py --apply` (with your allowlist) + WAF in front.
3. Deploy the three Sigma rules and the Suricata rules (alert-only, then tune).
4. Run the hunt.md queries over the pre-patch window — if anything fired, rotate
   credentials and review DB audit logs for that instance.

## Limits of this kit
- The advisories name no vulnerable endpoints, parameters, IOCs, payloads or
  vendor signatures, so detection is pattern-based, not product-specific.
- No PoC exists publicly; assume probing begins once one leaks (CVSS 9.8,
  unauthenticated). Negative-day stance: deploy detection before patch week ends.
