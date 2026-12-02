# CodeIgniter4 upload-validation bypass → RCE (CVE-2026-142155) — Defense Kit

**Threat (per brief, 2026-12-02):** critical; CodeIgniter4 < 4.7.5 upload-validation bypass via
trailing dots + PHP extensions → RCE. CVSS 9.3 per NVD/VulnCheck (brief said 9.8; the record says 9.3).
Vendored fixed version: **4.7.5** (GHSA-4hwf-v4mp-hf6c). Not on CISA KEV; no public PoC indexed as of 2026-12-02 — treat as unconfirmed and high-priority.

**Who is exposed:** any app running CodeIgniter4 < 4.7.5 that accepts file uploads, especially where the
upload directory is web-accessible and PHP-executing and filenames are client-supplied.

## Files
- `check_exposure.py` — read-only; checks this machine for installed CodeIgniter4 version (composer.json/lock, vendor), risky upload-dir config hints, and exposed services. Prints verdict. No changes.
- `mitigate.sh` — hardening steps (upgrade to 4.7.5+, rename uploads server-side, block PHP execution in upload dirs, add content/extension check). DRY-RUN by default; `--apply` to change anything (still prints changes first).
- `rules/upload_bypass_filenames.yar` — YARA rule to flag suspicious filenames/content (trailing dots + php/phtml/phar).
- `rules/upload_bypass_events.yml` — Sigma rules for log/WAF events.
- `rules/upload_bypass.rules` — Suricata/Snort (ET-style) rules for suspicious multipart uploads.
- `hunt.md` — hunt queries (Splunk SPL, KQL, grep/jq).
- `hunt/sample_logs/` — synthetic sample log to test Sigma/grep/jq.

## Usage
- `python3 check_exposure.py`
- `bash mitigate.sh` (dry-run) / `bash mitigate.sh --apply`
- `yara rules/upload_bypass_filenames.yar <file>` or `yara rules/upload_bypass_filenames.yar <dir>`
- `sigma check rules/*.yml` (sigma-cli)
