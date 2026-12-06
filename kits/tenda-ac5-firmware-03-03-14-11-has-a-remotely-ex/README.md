# CVE-2026-144937 — Tenda AC5 ucloud stack overflow (defense kit)
Scope: Tenda AC5 firmware 03.03.14.11. Function app_set_ucloud_info_manage_en, component ucloud. CVSS 9.4 (Critical), remote, CWE-119/CWE-121. Published 2026-12-05, status Deferred, not known-exploited, no public PoC in the record.

Who is exposed: anyone running Tenda AC5 with firmware 03.03.14.11. No patch guidance confirmed yet — treat as unpatched until Tenda publishes one.

Files:
- detections/cve-2026-144937.yml (Sigma) — log-based detection for ucloud config/management events on/near the device.
- detections/cve-2026-144937.yar (YARA) — suspicious ucloud firmware-payload-shaped content.
- detections/cve-2026-144937.rules (Suricata/Snort) — network-layer inspection hint; best-effort, NOT a real exploit signature (no public PoC, do not rely on it alone).
- hunt.md — hunt queries (grep/jq, Splunk SPL, KQL) for firmware/config review and traffic review.
- check_exposure.sh — read-only local check: listening services, installed/known Tenda AC5 artifacts, flags 03.03.14.11 references. Does NOT scan other machines.
- mitigate.sh — hardening steps, DRY-RUN by default (prints actions); applies only with --apply.

Honest limits: NVD record gives no IOCs, no network signatures, no vendor patch. Rules are best-effort. The main control is inventory + segmentation + firewall.
