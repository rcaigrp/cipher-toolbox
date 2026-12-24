#!/usr/bin/env bash
# mitigate.sh — LiteLLM proxy hardening / workaround steps for the five Dec 18 2026
# maintainer advisories. DRY-RUN BY DEFAULT: prints what it WOULD change and touches
# nothing. Only --apply writes anything (config backups created as <file>.bak-<ts>).
#
# Steps (all from the vendor guidance / advisory write-ups):
#   1. Upgrade target hint: install litellm >= one of 1.108.33 / 1.112.9 / 1.113.7 / 1.114.1
#      (enterprise: v1.108.23-lts-enterprise.1 / v1.112.1-enterprise.1 or later).
#   2. Config: REMOVE general_settings.parse_request_body_like_route: false
#      (the "fix" toggle that actually REINTRODUCES the 9.9 parser-confusion bug).
#   3. Config: flag MCP servers with auth_type: oauth2 for manual review
#      (GHSA-p8hg-wgxh-3m7x discovery SSRF — needs human judgement, never auto-edited).
#   4. Print the key-rotation checklist (master key, DB creds, SALT_KEY, provider keys,
#      audit attacker-created proxy_admin users / virtual keys / custom_code guardrails).
#
# Usage:  ./mitigate.sh [--apply] [path/to/config.yaml ...]
#         With no config path, scans $HOME, /etc, /opt (maxdepth 4) for LiteLLM configs.

set -u

usage_help() {
  cat <<'EOF'
mitigate.sh — LiteLLM proxy hardening for the five 2026-12-18 advisories.
DRY-RUN BY DEFAULT: prints what it WOULD change and writes nothing.

Usage:
  ./mitigate.sh                       dry run; scans $HOME, /etc, /opt (maxdepth 4)
  ./mitigate.sh [--apply] [config.yaml ...]

Options:
  --apply     actually edit the configs (each one backed up as <file>.bak-<ts>)
  -h, --help  show this help and exit
EOF
}

case "${1:-}" in
  -h|--help) usage_help; exit 0 ;;
esac

APPLY=0
[ "${1:-}" = "--apply" ] && { APPLY=1; shift; }

CONFIGS=("$@")
if [ "${#CONFIGS[@]}" -eq 0 ]; then
  mapfile -t CONFIGS < <(find ${LITELLM_CONFIG_EXTRA:-} "$HOME" /etc /opt -maxdepth 4 -type f \
    \( -name 'config.yaml' -o -name 'litellm_config*.yaml' -o -name 'litellm_config*.yml' -o -name 'litellm*.yml' \) \
    -not -path '*/node_modules/*' -not -path '*/.venv/*' 2>/dev/null | head -20)
fi
# keep only files that actually look like a LiteLLM proxy config
FILTERED=()
for cfg in "${CONFIGS[@]}"; do
  grep -qiE 'litellm|model_list|router_settings|general_settings|litellm_settings' "$cfg" 2>/dev/null && FILTERED+=("$cfg")
done
CONFIGS=("${FILTERED[@]:-}")
[ "${#CONFIGS[@]}" -eq 1 ] && [ -z "${CONFIGS[0]}" ] && CONFIGS=()

TS=$(date +%Y%m%d-%H%M%S)
CHANGES=0

hr() { printf '%s\n' "------------------------------------------------------------"; }
would() { CHANGES=$((CHANGES+1)); printf '[WOULD] %s\n' "$1"; }
did()   { printf '[DONE] %s\n' "$1"; }
info()  { printf '[..] %s\n' "$1"; }

hr; echo "LiteLLM mitigation — DRY-RUN (no changes) — $(date -u '+%F %T UTC')"; [ "$APPLY" -eq 1 ] && echo "*** --apply: changes WILL be written ***"; hr

# ---- 1. upgrade ---------------------------------------------------------------
echo; echo "== Step 1: package upgrade (never done by this script) =="
if command -v pip >/dev/null 2>&1 && pip show litellm >/dev/null 2>&1; then
  CUR=$(pip show litellm 2>/dev/null | awk '/^Version:/{print $2}')
  would "pip install -U 'litellm>=1.114.1'   (or 1.113.7 / 1.112.9 / 1.108.33 to stay on that branch); currently: $CUR"
  info "Enterprise deployments: pull v1.108.23-lts-enterprise.1 / v1.112.1-enterprise.1+ from BerriAI's private registry instead."
else
  info "No litellm package visible to pip for this user; upgrade happens wherever the proxy actually runs (container/systemd). See check_exposure.sh output."
fi

# ---- 2. config: parse_request_body_like_route ---------------------------------
echo; echo "== Step 2: config — remove parse_request_body_like_route: false =="
if [ "${#CONFIGS[@]}" -eq 0 ]; then
  ok_none=1; info "No LiteLLM config files found in the search paths."
fi
for cfg in "${CONFIGS[@]}"; do
  [ -f "$cfg" ] || continue
  if grep -nEi 'parse_request_body_like_route\s*[:=]\s*(false|0)\s*$' "$cfg" >/dev/null 2>&1; then
    would "$cfg: delete the parse_request_body_like_route: false line(s) — its absence restores safe shared parsing (GHSA-6g5v-v6mm-qqfv). Lines:"
    grep -nEi 'parse_request_body_like_route\s*[:=]\s*(false|0)\s*$' "$cfg" | sed 's/^/        /'
    if [ "$APPLY" -eq 1 ]; then
      cp -a "$cfg" "$cfg.bak-$TS"
      sed -Ei '/parse_request_body_like_route[[:space:]]*[:=][[:space:]]*(false|False|0)[[:space:]]*$/d' "$cfg"
      did "removed from $cfg (backup: $cfg.bak-$TS)"
    fi
  else
    info "$cfg: no dangerous parse_request_body_like_route setting found."
  fi
done

# ---- 3. MCP oauth2 review (flag only, never auto-edit) ------------------------
echo; echo "== Step 3: MCP auth_type: oauth2 servers — manual review =="
for cfg in "${CONFIGS[@]:-}"; do
  [ -f "$cfg" ] || continue
  if grep -nE 'auth_type[[:space:]]*[:=][[:space:]]*["'"'"']?oauth2' "$cfg" >/dev/null 2>&1; then
    would "$cfg: contains MCP server(s) with auth_type: oauth2 — a human must confirm each discovery URL resolves only to trusted public hosts. GHSA-p8hg-wgxh-3m7x lets an unvalidated discovery doc redirect the proxy to loopback/private/cloud-metadata addresses (unauth SSRF). Consider refusing the feature on the proxy side until patched."
    grep -nE 'auth_type[[:space:]]*[:=][[:space:]]*["'"'"']?oauth2' "$cfg" | sed 's/^/        /'
  fi
done

# ---- 4. rotation checklist -----------------------------------------------------
echo; echo "== Step 4: rotation & audit checklist (human actions; never automated here) =="
cat <<'EOF'
  [ ] Rotate the proxy master key (LITELLM_MASTER_KEY) — any RCE reads it from process env.
  [ ] Rotate DB credentials in DATABASE_URL and audit the LiteLLM DB for attacker-created
      rows: proxy_admin users, virtual keys, custom_code guardrail entries.
  [ ] Rotate SALT_KEY / LITELLM_SALT_KEY (virtual key tokens are derived from it).
  [ ] Rotate EVERY provider credential the proxy holds (OpenAI/Anthropic/Azure/Bedrock/
      Vertex, plus any cloud creds in the container env) — GHSA-6g5v-v6mm-qqfv can leak
      them per-request via provider redirect/SSRF.
  [ ] If the pre-patch version was < 1.108.21 / 1.111.1: treat as potentially compromised
      and rebuild the container from a clean image rather than patching in place.
  [ ] Enable/verify audit logging of admin actions (user/key/guardrail changes) and alert
      with the Sigma rules in detection/.
  [ ] Confirm litellm_settings.max_budget exposure: unauth spend forgery (GHSA-9wxp-g93x-vmcv)
      can exhaust budgets; keep budget alerts on and watch for budget_exceeded spikes.
EOF

hr
if [ "$APPLY" -eq 1 ]; then
  echo "APPLY mode: $CHANGES change group(s) executed (config edits only; upgrades and rotations remain human steps)."
else
  echo "DRY-RUN complete: $CHANGES change group(s) would be made. Re-run with --apply to write config fixes."
fi
hr
exit 0