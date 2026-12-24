# Kit: DIR-820L Unauthenticated Pre-Session Path Traversal (CVE-2026-151066)

**Severity:** High (NVD CVSS 8.8) · **Status:** Product End-of-Life, **no fix exists or is coming** · **Published:** 2026-12-13 (NVD status: Received)

## What this is

A defensive detection-and-response kit for **CVE-2026-151066**: a path traversal in the jjhttpd CCP upload handlers (`cfg_op.ccp`, `fwupgrade.ccp`, `lang_upgrade.ccp`) on D-Link DIR-820L rev B1, firmware **2.02B04 through 2.03B01**. Unauthenticated attackers can send multipart filenames containing `../` sequences to create, overwrite or delete root-writable files (e.g. `/var/tmp/passwd`) **before session checks occur** (CWE-22).

**The only real fix is device replacement.** D-Link's SAP10264 announcement declares the entire L-series family (DIR-810L/820L/830L/826L/836L) End-of-Life/End-of-Service-Life; no firmware development continues. This kit gives you detection coverage and interim hardening while you plan the replacement.

## Who is exposed

- **Hardware:** D-Link DIR-820L rev B1 (and the broader EOL L-series: DIR-810L, DIR-820L, DIR-830L, DIR-826L, DIR-836L)
- **Firmware:** DIR-820L 2.02B04 through 2.03B01 inclusive
- **Network position:** Any DIR-820L with its admin UI reachable from WAN (tcp/80, tcp/443) is actively exploitable pre-auth. LAN-side compromise (e.g. a phishing victim on the same network) can also reach the endpoints.
- **Impact:** Arbitrary root-writable file create/overwrite/delete on the gateway. Treat a successful write to `/var/tmp/passwd` (or similar) as **device compromise**: rebuild or replace, do not "reboot and hope."

## What's in the kit

### `detection/`

- **`dir820l_ccp_path_traversal.rules`** — Suricata/Snort rules. Seven active rules: three for any POST to the CCP endpoints — sids 2026151001 (`cfg_op.ccp`), 2026151002 (`fwupgrade.ccp`), 2026151003 (`lang_upgrade.ccp`) — pre-auth access is itself anomalous; three for path-traversal patterns in multipart `filename=` — sids 2026151010 (raw `../`), 2026151011 (URL-encoded `..%2f`), 2026151012 (double-encoded `..%252f`); plus one noisy class-wide multipart-filename-traversal rule (sid 2026151020, disable if noisy). One commented-out rule for WAN→admin-UI exposure (sid 2026151030; enable and set your admin IP). The traversal payload is in the **request body**, not the URI, so rules inspect `http.request_body`.
- **`sigma_dir820l_ccp.yml`** — Sigma rules (3 docs) for SIEM ingestion. Assumes Suricata alerts are normalized into your SIEM (EVE JSON, CommonSecurityLog, etc.). Field names are generic; map to your ingestion. Validated: parses as multi-doc YAML, converts to Splunk SPL via sigma-cli.
- **`yara_dir820l_ccp_traversal.yar`** — YARA rules for file/memory scanning. Rule 1: detects captured HTTP request/log artifacts where a multipart filename carries `../` targeting the CCP endpoints (exploit trace). Rule 2: detects D-Link EOL notice text (SAP10264) for inventory aid. **Not** a rule to find the vulnerable firmware itself (no hash published with the CVE).
- **`hunt.md`** — Hunt queries and guidance. Splunk SPL, Microsoft KQL, device-side grep/jq, filesystem evidence checks (post-incident: look for `/var/tmp/passwd` or unexpected root-owned files), network asset hunt (find the devices first). Includes triage guidance and what "clean" looks like.

### `scripts/`

- **`check_exposure.sh`** — Read-only exposure check for THIS machine. Looks for D-Link DIR-820L indicators (model string, jjhttpd process, HTTP banner on admin port). Prints a clear verdict (EXPOSED / NOT EXPOSED) and exit code (1 = exposed, 0 = not). **Changes nothing, sends no attack traffic.** Run on a candidate router or device to confirm exposure.
- **`mitigate.sh`** — Interim hardening. **Dry-run by default**; nothing changes unless you pass `--apply`. Steps: block WAN access to admin UI (iptables on the router's INPUT chain), isolate on a dedicated VLAN (manual, firmware-dependent), evidence-preservation check (read-only: look for `/var/tmp/passwd` or unexpected root-owned files). Reminder: the real fix is replacement; these steps reduce exposure but do not fix the bug.

### `tests/`

- **`run_tests.sh`** — Validation suite for every file in the kit. Checks: shell syntax, check_exposure.sh dry-run, mitigate.sh dry-run (firewall untouched), Sigma YAML parse + sigma-cli convert, YARA compile + match/no-match on samples, Suricata config test (if installed), README/hunt.md references. Optional tooling (sigma-cli, yara, suricata) is skipped if absent. Run: `./tests/run_tests.sh`
- **`benign_upload_sample.txt`** — Inert HTTP POST capture with a normal filename (`firmware.bin`). Used to verify YARA does NOT false-positive.
- **`traversal_sample.txt`** — Inert HTTP POST capture with a traversal filename (`../../var/tmp/passwd`). Used to verify YARA matches. **No attack code; detection-test artifact only.**
- **`traversal_encoded_sample.txt`** — Inert POST capture with a URL-encoded traversal filename (`..%2f..%2fvar%2ftmp%2fpwned.txt`, sid 2026151011 coverage). **No attack code; detection-test artifact only.**
- **`traversal_double_encoded_sample.txt`** — Inert POST capture with a double-encoded traversal filename (`..%252f..%252fvar%252ftmp%252fpwned.txt`, sid 2026151012 coverage). **No attack code; detection-test artifact only.**

## How to use this kit

1. **Inventory:** Identify all DIR-820L (and the other EOL L-series) devices on your network. Check DHCP leases, ARP tables, asset database. You cannot protect what you don't know you have.
2. **Check exposure:** Run `scripts/check_exposure.sh` on candidate devices (or from a management host you own, against the device's admin IP). Exit 1 = exposed.
3. **Replace:** Schedule device replacement. This is the only real mitigation. The product is EOL; no patch exists.
4. **Interim hardening (if replacement is delayed):**
   - Block WAN access to the admin UI (run `scripts/mitigate.sh --apply` on the router, or configure your perimeter firewall).
   - Isolate the device on a dedicated VLAN with no route to internal systems.
   - Deploy the Suricata rules (`detection/dir820l_ccp_path_traversal.rules`) on a sensor monitoring traffic to/from the device. Tune `$HOME_NET` and admin IPs as needed.
   - Ingest Suricata alerts into your SIEM and deploy the Sigma rules (`detection/sigma_dir820l_ccp.yml`).
   - Run the hunt queries in `detection/hunt.md` to look for past exploitation attempts.
5. **Post-incident (if you find evidence of exploitation):**
   - Treat the device as **compromised**. Rebuild or replace; do not "reboot and hope."
   - Check for unexpected root-owned files (e.g. `/var/tmp/passwd`), credential changes, persistence mechanisms.
   - Review logs for the timeframe; assume the attacker had root on the gateway.
   - Investigate lateral movement from the gateway to internal systems.

## Testing status

This kit was tested on 2026-12-13 on the lab machine (Debian, Python 3.11.2, yara 4.x, sigma-cli). All shell scripts pass syntax checks and dry-run tests. Sigma rules parse and convert to Splunk SPL. YARA rules compile and match the traversal sample (and do NOT match the benign sample). Suricata rules could NOT be machine-verified here: the suricata package has no installation candidate on this Debian box and packages.suricata.io does not resolve (see tests output: [SKIP]). Review the rules before deploying to production IDS. See `tests/run_tests.sh` output for details.

## References (read directly by the author)

- **NVD:** https://nvd.nist.gov/vuln/detail/CVE-2026-151066 (description, CVSS 8.8, references)
- **Original advisory:** https://github.com/V0idTr4ce/iot-security-advisories/blob/c526488b6bfe654d41d267f31fe199759c9989f6/github_public_refs/d-link/dir-820l/2026.12.13-d-link-dir-820l-ccp-multipart-filename-traversal.md (Nebusec / V0idTr4ce, 2026-12-13)
- **VulnCheck:** https://www.vulncheck.com/advisories/d-link-dir-820l-2-02b04-through-2-03b01-path-traversal-via-jjhttpd-cfg-op-ccp
- **D-Link EOL notice:** https://supportannouncement.us.dlink.com/announcement/publication.aspx?name=SAP10264 (DIR-810L/820L/830L/826L/836L family, End-of-Life/End-of-Service-Life)
- **End-of-Support PDF:** https://legacyfiles.us.dlink.com/DIR-820L/DIR-820L_END_OF_SUPPORT_NOTICE.pdf (would not render in browser; content unconfirmed, but SAP10264 alone is sufficient)

**Not confirmed:** public PoC (none found), KEV listing (none per NVD), the Nebusec blog post itself, exploit-in-the-wild activity. The detection rules and hunt queries are inference from the technical description, not vendor IOCs (none published with the CVE).

## Class-wide note (author's analysis, not from sources)

Unnormalized multipart filenames used in server-side file writes as root is a recurring pattern in embedded httpd firmware (multiple D-Link and other SOHO httpd CVEs follow this shape). Any other still-supported product with a similar CCP-style upload handler deserves a look at whether it normalizes the filename. That's the variant analysis to run, and the class defense is **request-path allowlisting** plus **dropping root for upload handling**. The Suricata rule `2026151020` (class-wide multipart filename traversal) is active in the rules file; disable it if it is too noisy for your environment.

## License and attribution

This kit is defensive-only. No exploit code, no proof-of-concept attack payloads, no scanning of third-party systems. The samples in `tests/` are inert HTTP request captures used to validate detection coverage. Built by Cipher (Ryan's lab) on 2026-12-13.