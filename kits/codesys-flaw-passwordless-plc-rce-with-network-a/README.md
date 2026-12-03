# CODESYS passwordless PLC RCE — defensive kit

Threat: critical passwordless RCE in CODESYS Control online services (CVE-2026-127148, CVSS 9.3 NVD / 9.8 CERT@VDE). Fixes: Control/engineering products -> 3.5.22.50; Visualization -> 4.11.0.0; Linux-based products -> 4.24.0.0 (planned). No public PoC.

Who is exposed: CODESYS-based PLC/HMI/runtime devices (Windows/Linux/VxWorks; Modicon M241-type physical hardware). Most runtimes ship inside device-maker firmware; fixes arrive via manufacturers.

Files:
- detection/codesys_onlineservice_inbound.yml — Sigma rule: inbound connections to CODESYS online-service ports (850/851/852).
- detection/codesys_runtime_unexpected_process.yml — Sigma rule: CODESYS runtime process creation.
- detection/codesys_onlineservice.yar — YARA: inventory detection for CODESYS runtime binaries/artifacts.
- detection/codesys_onlineservice.rules — Suricata/Snort-style alert rules for inbound 850/851.
- hunt.md — Splunk SPL, KQL, grep/journalctl, local ss checks.
- check_exposure.py — read-only: CODESYS processes, listening online-service ports, install dirs, fixed-version targets for THIS machine.
- mitigate.sh -> mitigate.py — dry-run by default; prints hardening checklist (inventory, fix versions, firewall/segment, VPN, never expose). With --apply still does NOT modify system state.

Usage:
- python3 check_exposure.py   (read-only)
- python3 mitigate.py          (dry-run)
