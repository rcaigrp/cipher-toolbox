# HestiaCP CVE-2026-160185 — FTP-path OS command injection → root

Defensive kit for **CVE-2026-160185**: an OS command injection in HestiaCP's
`bin/v-change-web-domain-ftp-path` that lets an **authenticated non-admin user who
already has a web domain and an FTP account** run arbitrary commands **as root** — a
tenant-to-root privilege escalation on a shared server.

- **NVD:** CVSS 8.6 HIGH (CWE-77/78), published 2026-12-27, status "Deferred", **not in CISA KEV**.
  https://nvd.nist.gov/vuln/detail/CVE-2026-160185
- **Vendor advisory:** GHSA-jhgf-cvhh-vr4x, "Remote code execution via v-change-web-domain-ftp-path
  allows Privilege Escalation to root", severity **Critical**.
  https://github.com/hestiacp/hestiacp/security/advisories/GHSA-jhgf-cvhh-vr4x
- **Fixed in 1.10.6** by commit `cd8970d37cf1d12584071ee057a186f68e42ee5f` (PR #5777).
  https://github.com/hestiacp/hestiacp/releases/tag/1.10.6

### Mechanism (from the advisory and the 1.10.5 source)
The FTP account's path argument (`ftp_path`) is resolved to an absolute path and then
interpolated **unvalidated** into a GNU sed expression that rewrites the home field in
`/etc/passwd`:

```sh
ftp_path_a=$(readlink -f "$HOMEDIR/$user/web/$domain/$ftp_path")
if [ -z "$(echo $ftp_path_a | grep $HOMEDIR/$user/web/$domain)" ]; then ... fi   # only an unanchored substring grep
...
sed -i "$str s%$old_path%$ftp_path_a%g" /etc/passwd                                # the sink
```

The only pre-fix validation is an **unanchored substring grep**, and the script runs as
**root** because of the blanket sudoers grant
(`hestiaweb ALL=NOPASSWD:/usr/local/hestia/bin/*`). The 1.10.6 fix drops the sed-on-`/etc/passwd`
approach entirely, validates the path format, uses `usermod -d`, and quotes variables.

### Version discrepancy (stated, not resolved)
NVD says affected "up to 1.10.5"; the GHSA advisory's affected range reads "< 1.10.5".
**Safe read: treat ≤ 1.10.5 as affected.** Upgrade to ≥ 1.10.6.

### Who is exposed
- HestiaCP hosts running **≤ 1.10.5**.
- The privesc population is specifically **authenticated non-admin users with a web domain
  AND an FTP account** — not unauthenticated remote takeover. If untrusted tenants existed
  on a ≤ 1.10.5 host, treat that host as **potentially root-compromised**, not merely at risk.
- Public exploit: NVD states "The exploit has been publicly disclosed and may be utilized."
  No public PoC was found on GitHub or Exploit-DB during investigation; no in-the-wild
  exploitation confirmed; not in KEV.

### What to do now
1. Upgrade all HestiaCP hosts to **≥ 1.10.6**.
2. Until patched, keep the panel (default **8083**) off public exposure (admin networks / VPN only).
3. Hunt for the behaviour in `hunt.md` on any host still ≤ 1.10.5.
4. Class-wide: this is a recurring HestiaCP bug class — unquoted/unvalidated user input into
   shell in root `bin/v-*` scripts. 1.10.6 fixes the same pattern in several sibling scripts.

---

## Files

### `check_exposure.py` — read-only exposure check (this machine only)
Checks the installed HestiaCP version vs 1.10.6, whether the vulnerable script is present,
whether the panel port is listening and on what address, whether a host firewall gates it,
and lists local HestiaCP users with a web domain (the privesc-risk population). Makes **no
changes**, needs no privileges beyond read access, and never contacts another host.
```
python3 check_exposure.py            # verdict: OK / INFO / WARN / HIGH / CRITICAL
python3 check_exposure.py --port 8083
python3 check_exposure.py --data-root /path   # testing only: point FS checks at a synthetic tree
```

### `mitigate.py` — hardening/workaround, **DRY-RUN by default**
Prints the vendor-guidance actions and only executes them with `--apply`. Steps:
`upgrade` (apt → ≥ 1.10.6), `restrict-panel` (gate the panel port to admin networks via ufw),
`audit-sudoers` (read-only inspection of the root NOPASSWD grant), `audit-tenant-users`
(read-only listing). Never writes exploit code; never runs HestiaCP mutating commands.
```
python3 mitigate.py                                  # dry run — prints everything, changes nothing
python3 mitigate.py --panel-allow 10.0.0.0/8,192.168.0.0/24
python3 mitigate.py --apply                          # actually perform non-skipped steps
python3 mitigate.py --skip upgrade --skip audit-sudoers
```

### `hunt.md` — hunt queries
Splunk SPL, Microsoft KQL (Defender for Endpoint), and plain grep/ausearch/jq for finding
`v-change-web-domain-ftp-path` calls with shell metacharacters, and for `sed`/shell children
of HESTIA root scripts. Field names must be tuned to your telemetry. Includes what a hit
means (possible root compromise on ≤ 1.10.5).

### `detection/` — rules
- `hestiacp_ftp_path_injection_audit.yml` (Sigma): `v-change-web-domain-ftp-path` calls whose
  `ftp_path` argument contains shell metacharacters.
- `hestiacp_sed_root_shell_metachar_child.yml` (Sigma, behavioural): a `sed`/shell/curl/wget
  child of a HESTIA `bin/v-*` script whose command line carries metacharacters.
- `hestiacp_ftp_path_injection.yar` (YARA): on-disk detection of the vulnerable script
  (pre-fix unsafe-sed + weak-grep construction) and a companion rule for the patched
  (usermod-based) form — for sweeping fleet/images/backups.
- `hestiacp_panel_exposure.rules` (Suricata/Snort): flags traffic to the panel port so you can
  confirm 8083 is not reachable from untrusted networks.

### `tests/` — self-tests (defensive fixtures only)
- `run_tests.sh`: one entry point. Runs the dependency check, both `--help`s, the two
  Python test files below, a `yara`-CLI sweep over full-script-shaped samples (if the
  `yara` binary is present) and `suricata -T` over the Suricata rule (if it is present).
  Exits 0 only if every assertion passed.
- `test_kit.py`: compiles the YARA rule, exercises both Sigma rules against synthetic
  malicious/benign log events (mini Sigma evaluator), and syntax-checks the Suricata rule.
- `test_scripts.py`: builds a synthetic HestiaCP tree, runs `check_exposure.py` against it,
  exercises the panel-port branch with a throwaway local listener, and runs `mitigate.py`
  in dry-run only (never `--apply`).

The "vulnerable" fixtures are inert shell-source snippets taken from the public upstream repo
for pattern matching; nothing in this kit is executed as an attack.

## Testing
Run everything with:

```
bash tests/run_tests.sh; echo $?
```

Dependencies are the `yara` and `yaml` Python modules (`pip install yara-python pyyaml`) plus,
optionally, the `yara`, `suricata` and `sigma` binaries for the extra checks. On this host
(Debian, Python 3.13.5, yara-python 4.5.2, yara 4.5.2, Suricata 7.0.10) the run reports
**`PASS=10 FAIL=0`** and exit code `0`; inside it, `test_kit.py` reports 23 passed / 0 failed
and `test_scripts.py` 20 passed / 0 failed.

Not covered here: `sigma convert` needs a query backend plugin, and none is installed on this
host, so the Sigma rules are validated as YAML and exercised through the mini evaluator in
`test_kit.py` rather than converted to a real backend query. `mitigate.py --apply` and a real
HestiaCP install are deliberately not exercised: the tests only ever build synthetic trees
(`--data-root`) and run `mitigate.py` without `--apply`.

## Sources
- https://nvd.nist.gov/vuln/detail/CVE-2026-160185
- https://github.com/hestiacp/hestiacp/security/advisories/GHSA-jhgf-cvhh-vr4x
- https://github.com/hestiacp/hestiacp/commit/cd8970d37cf1d12584071ee057a186f68e42ee5f
- https://github.com/hestiacp/hestiacp/pull/5777
- https://github.com/hestiacp/hestiacp/releases/tag/1.10.6
