# D-Link DIR-629 OS Command Injection (CVE-2026-138201) - Defensive Kit

**Threat:** Remote OS command injection in D-Link DIR-629 firmware (1.03.B01_CN), component NTP Time Service, file `/etc/services/DEVICE.TIME.php`, argument `server`. CVSS 8.6 (HIGH), CWE-77/CWE-78. Exploit reported publicly available but unconfirmed as working PoC. Not in CISA KEV (checked: known_exploited=false).

**Who is exposed:** anyone running D-Link DIR-629 (v1.03.B01_CN), especially if the management/HTTP interface or NTP service is reachable from untrusted networks.

## Files
- `rules/cve-2026-138201.yml` - Sigma rule: suspicious NTP/DEVICE.TIME.php requests and command-injection-looking input in HTTP/web logs.
- `rules/cve-2026-138201.yar` - YARA rule: matches suspicious injection-like payloads in NTP/php-related files (read-only scan target).
- `rules/cve-2026-138201.rules` - Suricata/Snort rule: flags HTTP requests targeting DEVICE.TIME.php with shell-metacharacter payloads.
- `hunt.md` - hunt queries (grep, Splunk SPL, KQL).
- `scripts/check_exposure.sh` - read-only local check: looks for exposed web/NTP listeners and any DIR-629-like files; prints a verdict.
- `scripts/mitigate.sh` - hardening steps, DRY-RUN by default; only changes with `--apply`.

## Usage
- Check exposure: `bash scripts/check_exposure.sh`
- Dry-run hardening: `bash scripts/mitigate.sh` (adds `--apply` to actually change things)
- YARA scan: `yara rules/cve-2026-138201.yar <target-file>`
- Suricata: `suricata -r <pcap> -S rules/cve-2026-138201.rules -k none`
- Sigma: validate with sigma-cli if available.

## Important
The DIR-629 is a consumer router; hardening usually means isolation/segmentation, not local patching. Vendor patch status is unknown. See mitigate.sh for workarounds.
- `tests_check.sh` - self-check: YARA fires on a sample injection payload, stays silent on a clean request, runs both scripts.

## Testing
- `bash tests_check.sh`
