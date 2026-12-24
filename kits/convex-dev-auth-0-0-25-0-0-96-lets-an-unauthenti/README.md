# @convex-dev/auth OTP account-takeover defense kit

Defensive detection + exposure/mitigation kit for the `@convex-dev/auth`
verification-code account-takeover class:

- **GHSA-hmvv-g278-4x95** (Critical, GitHub-Reviewed): 0.0.25-0.0.96 - unauthenticated
  account takeover by brute-forcing email/phone verification codes. Fixed in 0.0.97,
  republished as 0.0.98 (0.0.97 shipped without TypeScript build output - broken).
- **GHSA-jrf4-9rqv-jq54** (Critical): *incomplete fix* for the above - affects
  0.0.97-0.0.99, patched in **0.0.100**.
- **GHSA-8294-qrgq-r2pw** (Critical): password brute force bypassing the sign-in rate
  limit, even on locked accounts - <0.0.99.
- **GHSA-v5f6-vr9p-5pr6** (Critical): account takeover via phone (SMS) sign-in - <0.0.99.
  A server-side fix went to **Convex cloud deployments only**; self-hosted/local
  deployments did NOT get it.
- **GHSA-2rvq-qw9x-f762** (Critical): takeover via Password email codes when `profile`
  changes the email - <0.0.100.
- Related older: CVE-2026-141544 / GHSA-c3rg-jwq9-3233 (High, CVSS 7.4, CWE-307):
  sign-in rate-limit bypass for Email/Phone OTP providers, <0.0.95.

**The "patch to 0.0.98+" advice that was circulating is stale. The correct floor for
v1 users is 0.0.100.** v2 (currently 2.1.0) is a separate, stable line.

## Who is exposed

- Any app running `@convex-dev/auth` v1 between 0.0.25 and 0.0.99 (inclusive), for
  at least one of the paths above. 0.0.98/0.0.99 users who believe they are safe are
  the most urgent correction.
- **Self-hosted or local Convex deployments are the exposed tail**: they never
  received the server-side phone-sign-in fix, so only the package upgrade protects
  them.
- Not confirmed: any in-the-wild exploitation, public PoC (advisory says details +
  PoC publish 30 days after the Dec 12, 2026 advisory - i.e. ~mid-January 2027),
  or CVSS scores for the 0.0.99/0.0.100-series advisories.

## Files

| File | What it is |
|---|---|
| `check_exposure.py` | Read-only check of THIS machine: installed/declared versions vs the 0.0.100 floor, risky config markers, listening sockets. Prints a verdict. |
| `mitigate.py` | Hardening/workaround helper. **Dry-run by default**; `--apply` only writes a `MITIGATION_NOTES.md` checklist into the target project. Never edits app code. |
| `detection/hunt.md` | Hunt queries: Splunk SPL, Microsoft KQL, plain grep/jq, plus triage order and known-unknowns. |
| `detection/rules/sigma/*.yml` | 5 Sigma rules (low-entropy rejection log, verify-code burst, code-failure→session correlation, password brute force on locked accounts, phone sign-in burst). |
| `detection/rules/yara/convex_auth_otp_takeover.yar` | YARA rules hunting the takeover artifacts (rejection log line, invalid-code events, session markers) in files/memory. |
| `detection/rules/suricata/convex_auth_otp.rules` | Suricata/Snort rules for auth-related HTTP traffic to/from Convex hosts. |
| `tests/` | Self-test scripts: `check_sigma.py`, `check_yara.py`, `check_suricata.py`, `run_tests.sh` (validates every rule file in this kit), plus `samples/` fixtures. |

## Usage

### check_exposure.py (read-only)

```bash
python3 check_exposure.py --path /path/to/project      # text verdict
python3 check_exposure.py --path . --json              # machine-readable
```

Exit code 1 = findings needing action. It scans `package.json`, `node_modules`,
lockfiles and auth-related source under the path you give, plus `/proc/net/*` for
listening sockets. It contacts nothing and changes nothing.

### mitigate.py (dry-run by default)

```bash
python3 mitigate.py --path /path/to/project            # print only
python3 mitigate.py --path /path/to/project --apply    # writes MITIGATION_NOTES.md only
```

It reports your current version resolution vs the floor, flags short verification-code
literals (<20 chars) and `profile`-callbacks that assign `email`, and prints the human
checklist. `--apply` never rewrites application code, lockfiles or configs.

### Detection

1. Load the Sigma rules into your SIEM's sigma converter (field names are generic -
   map `message`/`target_account`/`src_ip` to your log schema).
2. Compile the YARA rules for memory/file hunting: `yara -w convex_auth_otp_takeover.yar <target>`.
3. Drop `convex_auth_otp.rules` into your Suricata rules dir and `suricata-update`/reload.
   Note: Convex traffic is typically TLS; these rules only fire where you can see
   plaintext (e.g. egress proxy logging, local dev). Treat them as best-effort.
4. Work `detection/hunt.md` top-down: the code-failure→session correlation (§1.1/§2.1)
   is the primary takeover hunt; run it across the whole exposure window
   (0.0.25-era → patch date), prioritising admin accounts.

## Test status (what was actually run on this machine)

- `tests/run_tests.sh` passes: all 5 Sigma YAML files parse and pass field checks;
  the YARA file compiles with yara-python 4.5.4 and matches a synthetic sample;
  all 4 Suricata rules pass the syntax linter.
- `check_exposure.py` run in dry mode against a synthetic vulnerable fixture
  (`tests/samples/vulnerable-project/`) correctly flags 0.0.96 as critical; against a
  clean dir it reports nothing found.
- `mitigate.py` run in default dry-run (no files written) and with `--apply` against a
  temp fixture (wrote only `MITIGATION_NOTES.md`).

Details and how to re-run: `tests/run_tests.sh`.
