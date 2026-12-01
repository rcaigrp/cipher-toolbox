# Moxa MGate 5121 v2.0 — Unauthenticated Root RCE (CVSS 9.8) — Defensive Kit

**Threat:** Critical. Moxa MGate 5121 Series (firmware v2.0) has an unauthenticated root RCE via the local-log
clear "diff" action — the request log path crosses into a shell `diff` command without quoting, reachable without a session.
A working PoC ships in a public GitHub repo (Exploit-Garbage/0day-Rubbish). Published Dec 1, 2026 via Full Disclosure.
**Status:** No CVE assigned, no Moxa advisory or patch confirmed. Treat as unauthenticated root RCE until Moxa confirms a fix.

## Who is exposed
- Anyone running or managing Moxa MGate 5121 Series gateways on firmware v2.0 (OT/industrial networks especially).
- Gateways reachable from untrusted networks or with the management/local interface exposed.

## Contents
- `detection/` — Sigma (*.yml), YARA (*.yar), Suricata (*.rules) detection rules.
- `hunt.md` — Hunt queries (grep/jq, Splunk SPL, KQL) for logs.
- `check_exposure.sh` — Read-only check of THIS machine: listening services, and local indicators of a Moxa-like local-log service.
- `mitigate.sh` — Hardening/workaround steps, DRY-RUN by default; only changes with `--apply`.

## How to use
1. Inventory MGate 5121 gateways first (this kit cannot do that). Isolate them on the OT/industrial network.
2. Run `./check_exposure.sh` on each host that runs or proxies MQTT/log services and review output.
3. Deploy detection rules to log pipeline / IDS.
4. Run `./mitigate.sh` (dry-run) to see the hardening steps; apply with `--apply` only where you intend to.

**Do not rely on this kit alone.** Contact Moxa for an official advisory; do not assume a patch exists.
