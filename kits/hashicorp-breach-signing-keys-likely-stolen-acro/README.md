# HashiCorp CI breach — signing keys likely stolen (HCSEC-2026-64) — defense kit

Threat: HashiCorp reports malicious CI activity (Dec 5, 2026). SafeDep reports two
automation accounts pushed secret-stealing code to 12 repositories; secrets reached
attacker servers from four repos, and release/signing credentials were placed in
artifacts in others. No evidence of compromised published releases yet; investigation ongoing.

## Files
- `check_exposure.sh` — read-only local check: Terraform/provider installs, lock files,
  exposed listening services. Prints a verdict. Run: `./check_exposure.sh`
- `mitigate.sh` — hardening steps (dry-run by default; `--apply` to change). Prints what it would do.
- `detection/ci-suspicious-activity.yml` — Sigma rules for suspicious CI/automation activity.
- `detection/secret-exfil-files.yar` — YARA for suspicious workflow/script files that exfiltrate env secrets.
- `detection/suspicious-egress.rules` — Suricata/Snort rules for egress to paste/webhook-style services and odd uploads.
- `hunt.md` — Splunk SPL / KQL / grep / jq hunt queries.
- `README.md` — this file.

## Use
1. Run `check_exposure.sh` on each build/CI host you own.
2. Review CI logs against Sigma rules and hunt.md queries.
3. Rotate signing/release credentials confirmed or suspected exposed BEFORE re-enabling releases.
4. Pin Terraform dependencies with lock files; pause automated upgrades; pin providers via official channels.
5. Run `mitigate.sh` (dry-run) then `--apply` for the local steps you trust.
