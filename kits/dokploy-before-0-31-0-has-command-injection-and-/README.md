# Dokploy patch `filePath` command injection / path traversal — defense kit (CVE-2026-159640)

Defensive kit for **CVE-2026-159640**: Dokploy **0.28.0 before 0.31.0** builds the deploy
patch command from an unsanitized patch `filePath`, letting an authenticated user with
service-create / patch permission inject shell commands or write files outside the code
directory during deployment (CWE-78). NVD CVSS **9.4 CRITICAL**, no KEV / in-the-wild flag
as of 2026-12-25.

**Two advisories, one target version.** The first fix shipped in **0.31.0**
(GHSA-6hx3-6r7f-pw6w), but the follow-up advisory **GHSA-phrr-h3mm-9vp6** says the patch
path still needed a fix in **0.31.1**. The safe target is **Dokploy >= 0.31.1** — not
merely 0.31.0. A public PoC repo exists (`googlesky/CVE-2026-159640`); this kit was built
without downloading or running it.

Who is exposed:
- Any Dokploy instance running **0.28.0 through 0.31.0**.
- Any account with patch-create / service-create rights on such an instance is a potential
  RCE path to the Dokploy host — treat those accounts as high risk until patched.

Sources: [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-159640) ·
[GHSA-6hx3-6r7f-pw6w](https://github.com/Dokploy/dokploy/security/advisories/GHSA-6hx3-6r7f-pw6w) ·
[GHSA-phrr-h3mm-9vp6](https://github.com/Dokploy/dokploy/security/advisories/GHSA-phrr-h3mm-9vp6) ·
[fix commit 0c424ec](https://github.com/Dokploy/dokploy/commit/0c424ec35de5570cce692a25cd08dd3cab7dec29) ·
[VulnCheck](https://www.vulncheck.com/advisories/dokploy-0.28.0-before-0.31.0-os-command-injection-via-patch-filepath)

## Files

### detection/ — detection content
- `detection/sigma_dokploy_patch_injection.yml` — two Sigma rules: (1) Dokploy patch API
  requests whose `filePath` carries traversal sequences or shell metacharacters;
  (2) suspicious shell processes spawned by a Dokploy deploy/patch workflow (behaviour-based,
  covers the whole command-injection class). Passes `sigma check` (0 errors, 0 issues) with
  sigma-cli. Adapt `logsource` field names to your pipeline.
- `detection/yara_dokploy_patch_injection.yar` — two YARA rules: (1) stored patch records /
  logs with `filePath` + shell metacharacters or traversal (for DB dumps, backups, request
  captures); (2) source-shape check for Dokploy <= 0.30.x `generateApplyPatchesCommand`
  without shell quoting. Compile with yara-python; 9/9 positive/negative test cases pass.
- `detection/suricata_dokploy_patch_injection.rules` — five Suricata rules for HTTP(S)
  requests to patch endpoints with malicious `filePath` bodies (traversal, `$(...)`,
  backticks, `&&`/`||`/`;`/`|`, encoded traversal, shell metacharacters). Loads in Suricata
  7 with 0 failures (5/5 rules) and was functionally tested on a synthetic pcap with full TCP
  handshakes: all five malicious requests alerted, the benign request did not.

### hunt/ — hunt queries
- `hunt/hunt.md` — seven read-only hunt queries: Splunk SPL (patch API calls with bad
  `filePath`; shell children of deploy processes), Microsoft KQL (process + file-write
  pivots), grep over Dokploy/journalctl logs, and jq/psql review of stored patch records.
  Includes triage notes for what a hit means.

### Scripts (run on the machine you are checking)
- `check_exposure.sh` — **read-only** exposure check for THIS machine. Finds the Dokploy
  version (docker containers, binary, version files), compares it against the safe target
  (>= 0.31.1), lists local listening sockets (flags panel port 3000 on non-loopback), and
  — if a Dokploy postgres container is reachable — runs a read-only SELECT for suspicious
  stored patch `filePath` values. Prints a clear verdict. Exit codes: 0 = not exposed /
  none found, 1 = vulnerable version, 2 = exposed (between-advisory version, risky
  exposure, or suspicious patch data).
- `mitigate.sh` — hardening/workaround steps from vendor guidance. **DRY-RUN by default**:
  prints everything it would do and changes nothing. With `--apply`: pins the Dokploy
  container image tag to the safe version guidance, checks the panel binding, and lists
  (never deletes) suspicious patch rows for manual review. Access-hygiene checklist is
  always printed for manual execution.

## Quick start

```bash
./check_exposure.sh          # is this machine exposed?
./mitigate.sh                # see what hardening would do (no changes)
sudo suricata -T -S detection/suricata_dokploy_patch_injection.rules   # syntax-check
sigma check detection/*.yml                                 # with sigma-cli
```

## Negative-day notes

- The fix commit (`0c424ec`) added `shell-quote` + code-directory containment and tests.
  If you run a Dokploy fork or a build between the two advisories, audit the same class:
  every place a **user-supplied path** reaches a **shell command string** (deploy hooks,
  patch application, backup/restore paths, compose service names). The same flaw pattern
  in sibling products (self-hosted PaaS panel tools that shell out) should be checked the
  same way.
- Class-wide defenses: restrict patch-create rights, run the Dokploy host with minimal
  privileges, segment it from sensitive networks, and alert on shell spawns from deploy
  workflows (Sigma rule 2) so future injection variants are caught even before a CVE.
