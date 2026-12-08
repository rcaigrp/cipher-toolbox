# Fortra — all Cobalt Strike license keys revoked (defensive kit)

Threat: Fortra revoked ALL Cobalt Strike license keys on 2026-11-30 after an "AI-driven cybersecurity event";
the Cobalt Strike download server was taken offline and external-facing Cobalt Strike / Brand Protection /
Suspicious Email Analysis / Cloud Email Protection services were disabled. Treat every existing 4.13 key as untrusted.

Who is exposed: anyone running Cobalt Strike 4.13 or older (or its named companion services). Do NOT
trust old keys; re-validate with Fortra and audit for unauthorized instances.

Files:
- check_exposure.sh — read-only audit of THIS machine: Cobalt Strike installations, listeners, configs, services. Prints a verdict.
- mitigation.py — hardening/workaround script, DRY-RUN by default. Use `--apply` to apply.
- sigma/ — Sigma rules (*.yml) for logs (CS process/service activity, license/download URLs).
- yara/ — YARA rules (*.yar) for files (Cobalt Strike artifacts).
- suricata/ — Suricata/Snort rules (*.rules) for network indicators (license/download server hostnames).
- hunt.md — hunt queries (Splunk SPL, Microsoft KQL, grep/jq).

All checks are read-only and touch only this machine. Nothing here is an exploit.
