# Ivanti ITSM unauthenticated RCE — defensive kit (CVE-2026-126124)

## What this is

Defence kit for the Ivanti IT Service Management **unauthenticated remote code
execution** vulnerability **CVE-2026-126124** (NVD: CVSS 10.0 CRITICAL,
**CWE-502 deserialization of untrusted data**, published 2026-12-08), and the
three **authenticated SQL injection** flaws fixed in the same advisory:
CVE-2026-126125 / -126126 / -126127 (CVSS 8.8, CWE-89).

Verified against NVD records on 2026-12-09 (this kit's only registry source):

| CVE | Type | Auth | CVSS | Fixed in |
|---|---|---|---|---|
| CVE-2026-126124 | Untrusted deserialization → RCE | **None** | 10.0 | ITSM **2026.3.1.3**; on-prem 2025.3 / 2025.4 / 2026.1 / 2026.2 + **Nov 2026 Security Patch** |
| CVE-2026-126125 | SQL injection | Required | 8.8 | same |
| CVE-2026-126126 | SQL injection | Required | 8.8 | same |
| CVE-2026-126127 | SQL injection | Required | 8.8 | same |

Exploitation status per NVD (checked 2026-12-09): `known_exploited: false`, no KEV
listing for any of the four. Ivanti's advisory (the only reference NVD lists) is
at https://hub.ivanti.com/s/article/Security-Advisory-Ivanti-ITSM-Multiple-CVEs —
confirm patch applicability there. Cloud-hosted instances were reported fixed on
Nov 8 (per The Hacker News); on-prem needs the Dec 8 patch. **No published IOC set,
Sigma/YARA/Suricata rules, or workaround were established in the evidence
available** — everything below is behaviour-based and needs tuning.

## Who is exposed

- On-prem Ivanti ITSM **before 2026.3.1.3**, and 2025.3 / 2025.4 / 2026.1 / 2026.2
  without the Nov 2026 Security Patch.
- Highest risk: ITSM web UI / API reachable from the internet or from untrusted
  networks — the RCE needs **no authentication**.
- Lower risk (but real): any authenticated user session is enough for the three
  SQLi flaws, so insider-account and phishing-credential scenarios apply.

## Files

### `check_exposure.sh` — read-only exposure check (this machine only)
Looks for running Ivanti/ITSM processes, install-directory and version markers,
and local listeners on ITSM-typical ports (80/443/8009/8080/8443/8083). Prints a
verdict: CRITICAL / WARN / OK. `--json` prints a single JSON verdict object on
stdout (human-readable progress goes to stderr). `--help` for usage; unknown
options exit 2. Never modifies anything; exits 1 only on findings. Run it on
candidate ITSM servers (your own infrastructure, not anyone else's).

### `mitigate.sh` — hardening helper, **dry-run by default**
Prints what it would do; changes nothing until `--apply`. With `--apply` it adds
a firewall rule restricting a chosen ITSM port (ufw/nft if present, else prints
the manual command) and runs read-only log-review greps for deserialization
markers. The real fix is patching; this only buys time by cutting exposure.

### `detection/ivanti-itsm-deser-rce.yml` — Sigma rules
Three rules: (1) Java-serialization markers (raw/base64 magic `rO0AB`, gadget
class names) in requests to ITSM endpoints; (2) suspicious child processes
(shells, interpreters, curl/wget) spawned by the ITSM/Java tier; (3) SQLi
probing against ITSM service URIs for the companion CVEs. Convert with
sigma-cli (`pip install sigma-cli`; `sigma convert -t <your-backend> rule.yml`)
for your SIEM. Rule IDs are kit-local; adjust `logsource` to your platform.

### `detection/ivanti-itsm-deser-rce.yar` — YARA rules
File/memory artefacts of a deser-to-RCE chain: Java serialization stream magic
(`AC ED 00 05`), ysoserial/commons-collections gadget strings, minimal JSP
web-shell markers. Scan web roots, upload stores, and memory dumps. Compile with
`yara -C rule.yar` or use yara-python.

### `detection/ivanti-itsm-deser-rce.rules` — Suricata/Snort rules
Four rules: serialization magic in POST bodies, `rO0AB` in URIs, gadget class
names in bodies, and SQLi probing against `/service/`. **Syntax-checked with
`suricata -T` is NOT possible on this build machine** (no suricata package
available); the rules are written to Suricata 7 conventions but must be
validated with `suricata -T -c suricata.yaml` in your IDS lab before enabling.
Test alert-only first; sids 20261209–20261212 are kit-local.

### `detection/hunt.md` — hunt queries
Splunk SPL (deser markers, child processes, SQLi probing), Microsoft KQL
(process creation + outbound connections from the app tier), and plain grep/jq
one-liners for raw and JSON access logs, plus what each hit class means.

### `test_files/` — sample data + self-test (read-only)
`make_samples.py` builds benign samples (a real Java-serialization-magic file,
a gadget-marker note, clean files, and log samples). `fake_listener.py` holds
test listeners on 8080/8009 so `check_exposure.sh` can be tested against a
listener without installing anything. `opt-ivanti/version.txt` is a fake
vulnerable install tree for `ITSM_ROOT=` testing. `run_tests.sh` runs the whole
kit check (sample build, YARA/Sigma/Suricata rule checks, exposure-check
behaviour) and prints PASS/FAIL counts.

## Order of operations

1. Inventory ITSM versions against the fixed versions above (patch first — it is
   the only complete fix).
2. Restrict exposure of unpatched systems (VPN / allow-list the admin UI) with
   `mitigate.sh` while patching proceeds.
3. Deploy the Sigma/KQL/Suricata detections and run the `hunt.md` queries over
   the last 90 days of logs to look for pre-patch attempts.
4. Re-run `check_exposure.sh` after patching to confirm.
