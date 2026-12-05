# Essential Widgets ≤3.2.1 — unauthenticated admin takeover (CVE-2026-142685)

Critical (CVSS 9.8) unauthenticated privilege escalation in the Essential Widgets WordPress plugin (<=3.2.1).
The `ew_tags_render_shortcode()` function passes the shortcode attribute `topic_count_scale_callback` unvalidated into `wp_tag_cloud()`, which calls it via `call_user_func()`. An unauthenticated attacker can invoke functions like `wp_set_auth_cookie` to mint auth cookies for a target account (e.g., user ID 1).

Note: NVD status is Deferred; no public PoC, KEV listing or in-the-wild exploitation is established. Patched version is NOT confirmed by the supplied evidence — check the vendor before relying on a fixed version.

Files:
- `rules/essential-widgets-topic-count-callback.yml` — Sigma rule for web access logs mentioning `topic_count_scale_callback`.
- `rules/essential-widgets-tags-shortcode.yar` — YARA rule for plugin source files matching the vulnerable pattern.
- `rules/essential-widgets-callback.rules` — Suricata/Snort rule for HTTP requests carrying `topic_count_scale_callback`.
- `hunt.md` — Splunk SPL / KQL / grep hunt queries.
- `check_exposure.py` — read-only local check: finds Essential Widgets plugin installs, versions (vulnerable vs 3.2.1), and shows what to review; prints a verdict.
- `mitigate.sh` — hardening/workaround steps, dry-run by default; only changes things with `--apply`.
