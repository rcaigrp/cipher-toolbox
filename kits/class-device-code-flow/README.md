# class-device-code-flow — OAuth 2.0 Device Authorization Grant (RFC 8628) abuse

Defensive kit for the bug class / attack technique: **an attacker completes the
device-side half of an OAuth 2.0 Device Authorization Grant for their own
client, and tricks a victim into completing the user-side half, so the IdP
issues tokens to the attacker's client for the victim's account.**

No malware, no exploit code, no scanned hosts. Everything here is detection
content, an exposure inventory check, and notes.

Contents:

```
FORESIGHT.md          the class, variant analysis, early-warning signs, do-now list
detections/
  sigma/              Sigma rules (auth-log based)
  sentinel/           KQL / Azure Resource Graph hunting queries
  suricata/           proxy/IDS rules for device-code pages in the wild
  yara/               YARA to find device-code phish lures / kits in mail gateways and repos
  hunt/               hunt queries + triage notes
check_exposure.py     READ-ONLY local exposure check (default: dry-run)
mitigate.sh           mitigation helper, DRY-RUN BY DEFAULT (needs --apply)
tests/                fake log lines + self-check (fake creds/emails only)
```

`check_exposure.py` is read-only: it reads config/manifest files you point it
at and reports device-code grants that are enabled, consent policy, redirect
settings, and whether your log source covers device-code events. It never
connects to any IdP and never writes anything.
