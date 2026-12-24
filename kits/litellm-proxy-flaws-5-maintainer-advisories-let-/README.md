# LiteLLM proxy flaws — defender kit (5 maintainer advisories, published 2026-12-18)

Detection + exposure-check + hardening kit for the five BerriAI LiteLLM proxy
advisories published 2026-12-18. Defensive only: no exploit or PoC code is included
or tested here.

**The threat, in one paragraph:** any caller holding *any* valid virtual key can
abuse a Content-Type interpretation conflict between the proxy's auth layer and its
route handlers (GHSA-6g5v-v6mm-qqfv, 9.9) to bypass request-body checks, redirect a
provider request (leaking that provider's key / SSRF to internal hosts), or read the
proxy process's environment — master key, DATABASE_URL, cloud credentials. The
unauthenticated spend-log injection path (GHSA-pr9m-xfj5-j534, 9.8 → GHSA-w3rf-r5cc-8jcg,
8.8) lets an attacker with no credentials create a `proxy_admin` user + virtual key,
register a `custom_code` guardrail that escapes its sandbox, and execute commands as the
proxy process. Two more unauthenticated Highs: spend forgery / budget exhaustion
(GHSA-9wxp-g93x-vmcv, 8.2) and OAuth MCP discovery SSRF (GHSA-p8hg-wgxh-3m7x, 7.5).
Scores are BerriAI's/Rescana's; **no CVE ids were assigned to these five yet.**
Patched in 1.108.33 / 1.112.9 / 1.113.7 / 1.114.1 (the unauth spend-log path closed
earlier in 1.108.21 / 1.111.1). Enterprise images lagged: fixes sat in a private
registry for a two-week embargo (`v1.108.23-lts-enterprise.1`, `v1.112.1-enterprise.1`+).
No CISA KEV listing for these five (as of 2026-12-17); four *earlier* LiteLLM CVEs
(CVE-2026-42208, -42271, -59822, -40217) are KEV-listed — this codebase is repeatedly
targeted. A "Vero" operational PoC is reported by The Hacker News but could not be
verified; the vendor states no in-the-wild exploitation is known.

**Who is exposed:** every self-hosted LiteLLM proxy on a version older than the four
fixed releases above, including enterprise deployments that believe they are current.
Versions < 1.108.21 / 1.111.1 should be treated as *potentially already compromised*.

## Files

### `check_exposure.sh` — is THIS machine exposed? (read-only)
Checks installed litellm versions (pip, docker), running processes, LiteLLM config files
(`parse_request_body_like_route: false` reintroduces the critical; `auth_type: oauth2`
MCP servers; `max_budget` exposure), listeners, and env-var *names* only (never values).
Prints a clear verdict. No changes, no network.
```
./check_exposure.sh
LITELLM_CONFIG_EXTRA=/path/to/configs ./check_exposure.sh   # add search dirs
```

### `mitigate.sh` — vendor-guidance hardening, DRY-RUN by default
Prints what it *would* change; writes nothing without `--apply`. With `--apply` it
backs up each config before editing (`.bak-<timestamp>`) and only touches
`parse_request_body_like_route: false` lines. Upgrade + key rotation are printed as a
human checklist — never automated (rotation touches live credentials).
```
./mitigate.sh                          # dry run
./mitigate.sh --apply [config.yaml …]  # edits, with backups
```

### `detection/litellm_body_parser_confusion.rules` — Suricata/Snort
Two HTTP rules: (sid 1000001) form-encoded Content-Type on a LiteLLM-style JSON API
path — broad, tune before blocking; (sid 1000002) *mixed-case* form Content-Type on
those paths — the exact parser-confusion pattern, treat as exploitation attempt on
unpatched versions. Verified live against Suricata 7.0.10 on loopback.

### `detection/*.yml` — Sigma rules (5)
- `litellm_custom_code_guardrail_registered.yml` — runtime `custom_code` guardrail registration (chain step 3, pre-RCE).
- `litellm_mixed_case_content_type.yml` — form Content-Type hitting JSON API routes (GHSA-6g5v-v6mm-qqfv signal).
- `litellm_spend_forge_after_auth_failures.yml` — spend-ledger writes right after a 401 burst (GHSA-9wxp-g93x-vmcv, and the unauth path of GHSA-pr9m-xfj5-j534).
- `litellm_proxy_admin_created.yml` — `proxy_admin` role/user created outside change process (chain step 2).
- `litellm_virtual_key_created.yml` — new/changed virtual keys outside change window.

### `detection/litellm_postcomp_artefacts.yar` — YARA
Three rules for post-compromise artefacts in files/memory: runtime custom_code
guardrail registration (sandbox-escape precursor), `proxy_admin` + env-harvest
patterns (master key / DB URL read from process env), and spend-log table touched
with SQL-injection markers. Matches on synthetic samples only — tune against your
own logs/images before blocking.

### `detection/hunt.md` — hunt queries
Splunk SPL, Microsoft KQL, and grep/jq for: mixed-case/form Content-Type on API
routes, proxy_admin/virtual-key creation, spend-forge after auth failures,
custom_code guardrails, MCP oauth2 discovery to private/loopback/metadata addresses,
budget_exceeded storms with no real usage.

### `tests/` — all tested on this machine
- `test_yara.py` — compiles the .yar and checks 3 positive + 1 negative sample.
- `test_sigma.py` — YAML-parses every Sigma rule.
- `test_suricata_live.sh` — full live test: `suricata -T` config check, then Suricata
  on loopback against `echo_server.py`, fed by `send_test_requests.py` (raw sockets,
  localhost only); asserts sid 1000001 and 1000002 fire and the benign request does not.
- `samples/` — fake credentials/configs for testing only (`litellm_config_bad.yaml`
  trips all three check_exposure.sh flags).
- `test_kit.sh` — runs everything above; exit 0 = all pass.

## Test results (2026-12-19, this machine)
`tests/test_kit.sh` → **ALL TESTS PASS** (exit 0); it bootstraps `.venv` from `requirements.txt` (yara-python, pyyaml) if the venv is absent — the venv itself is not needed for the kit and can be deleted): YARA compile+match, 5 Sigma YAML
parses, check_exposure.sh flags/dry-run behaviour, mitigate.sh dry-run made no
changes and `--apply` on a copy removed the line with a backup, Suricata rules load
clean and both sids fired live on loopback.

## Priority actions (from the advisories)
1. Upgrade to 1.108.33 / 1.112.9 / 1.113.7 / 1.114.1 (enterprise: the private-registry
   images above — "current" ≠ patched during the embargo).
2. Never set `general_settings.parse_request_body_like_route: false` — it
   reintroduces the critical.
3. If < 1.108.21 / 1.111.1 before patching: treat as compromised — rotate master key,
   SALT_KEY, DB creds, every provider/cloud credential in the proxy env; audit for
   attacker-created proxy_admin users, virtual keys and custom_code guardrails;
   rebuild the container rather than patch in place.