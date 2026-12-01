# PraisonAI <0.3.155 — unauthenticated /agents,/teams,/sessions,/run bypass

**Threat.** CVE-2026-140348 (NVD, published 2026-12-01, Deferred, CVSS 9.3 Critical, CWE-306). PraisonAI/aiui <0.3.155: AuthEnforcementMiddleware only enforces auth on paths under `/api/`, while the same handlers are mounted unprefixed at `/agents`, `/teams`, `/sessions`, `/run`. Unauthenticated callers can reach protected handlers (read config, create sessions, run agents). Patched in 0.3.155. Not in CISA KEV; no evidence of in-the-wild exploitation. Advisory CVSS was unverified in the brief; treat 9.3 as the NVD-confirmed score.

**Who is exposed.** Any host running aiui/PraisonAI < 0.3.155 with `AUTH_ENFORCE=true` and the unprefixed routes reachable (directly or via a reverse proxy exposing the app port).

## Files
- `rules/unprefixed_routes.yml` — Sigma rule for application/proxy access logs: 4xx/2xx on unprefixed routes while AUTH_ENFORCE is on.
- `rules/praisonai_auth_bypass.yar` — YARA rule to flag suspicious files (e.g. logs/configs naming the unprefixed routes + AUTH_ENFORCE) — see note in file.
- `rules/praisonai_unprefixed.rules` — Suricata/Snort rules for HTTP requests to unprefixed routes.
- `hunt.md` — Splunk SPL, Microsoft KQL, plain grep/jq hunt queries.
- `check_exposure.py` — read-only check of THIS machine: installed aiui/praisonai versions, AUTH_ENFORCE config, local ports listening. Prints verdict.
- `mitigate.sh` — dry-run by default; with `--apply` prints the actual hardening steps (env var, proxy gate, firewall). Does NOT edit your files without `--apply`.

## How to use
1. Run `python3 check_exposure.py` (or ./check_exposure.py) — fix anything it flags.
2. Review `mitigate.sh` (dry run first), then apply manually.
3. Deploy Sigma/Suricata rules; run hunt queries in your SIEM.
4. Upgrade to aiui/PraisonAI >= 0.3.155.

## Out of scope
This kit is defensive only. No exploit code, no scanning other machines.
