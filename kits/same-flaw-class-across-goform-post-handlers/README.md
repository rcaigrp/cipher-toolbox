# Same flaw class across /goform/ POST handlers (Edimax APs)

Critical threat: repeaterSSID argument injection in the `/goform/formWlbasic` POST handler leads to remote command injection. Same class in CVE-2026-145770 (Edimax BR-6288ACL 1.12, CVSS 9.3, public PoC) and CVE-2026-9297 (Edimax BR-6428NS 1.10, CVSS 2.1, public disclosure, vendor no response). Both CWE-74/CWE-77. No fixes known; status Deferred.

Who is exposed: Edimax access points running affected firmware; any host that reaches the management interface.

Files:
- `detection/goform_formwllbasic_sig.yml` — Sigma rule for access/proxy logs flagging POSTs to /goform/formWlbasic with shell metacharacters in repeaterSSID.
- `detection/goform_formwllbasic.yar` — YARA rule (strings/patterns, defensive) for payloads/logs containing the endpoint+argument with shell metacharacters.
- `detection/goform_formwllbasic.rules` — Suricata/Snort rules for network detection of the same pattern.
- `hunt.md` — hunt queries: Splunk SPL, Microsoft KQL, grep/jq.
- `check_exposure.sh` — read-only check on THIS machine: listening services / local listeners on management ports, mounted firmware files, etc. Prints verdict. No changes.
- `mitigate.sh` — hardening steps, DRY-RUN by default (`--apply` needed). Not a patch; no firmware fix exists.

Usage: run `bash check_exposure.sh` (read-only). Run `bash mitigate.sh` for plan; `bash mitigate.sh --apply` to apply local steps (only firewall/config changes on THIS machine).
