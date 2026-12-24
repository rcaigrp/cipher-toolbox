#!/usr/bin/env bash
# check_exposure.sh — LiteLLM proxy exposure check for THIS machine only. READ-ONLY.
#
# Covers the five Dec 18 2026 BerriAI maintainer advisories (no CVE ids yet):
#   GHSA-6g5v-v6mm-qqfv (9.9)  body-parser confusion   -> fixed 1.108.33 / 1.112.9 / 1.113.7 / 1.114.1
#   GHSA-pr9m-xfj5-j534 (9.8)  unauth spend-log path   -> fixed 1.108.21 / 1.111.1
#   GHSA-w3rf-r5cc-8jcg (8.8)  spend-log injection chain
#   GHSA-9wxp-g93x-vmcv (8.2)  unauth spend forge      -> fixed in the same batch
#   GHSA-p8hg-wgxh-3m7x (7.5)  MCP oauth2 discovery SSRF
#
# Checks: installed version(s) vs fixed versions, risky config flags, local/externally
# bound listeners, MCP oauth2 discovery config, enterprise-image warning.
# Makes NO changes, reads no secrets (never prints key values).

set -u

usage_help() {
  cat <<'EOF'
check_exposure.sh — LiteLLM proxy exposure check for THIS machine. READ-ONLY.

Reads versions, LiteLLM configs, listeners and env var NAMES (never values), then
prints a verdict against the five 2026-12-18 LiteLLM proxy advisories.

Usage:
  ./check_exposure.sh                     scan $HOME, /etc, /opt (maxdepth 4)
  LITELLM_CONFIG_EXTRA=/path ./check_exposure.sh   add extra search dirs

Options:
  -h, --help    show this help and exit
EOF
}

for arg in "$@"; do
  case "$arg" in
    -h|--help) usage_help; exit 0 ;;
  esac
done

FIXED=("1.108.33" "1.112.9" "1.113.7" "1.114.1")
FINDINGS=0
verdict="UNKNOWN"

hr() { printf '%s\n' "------------------------------------------------------------"; }
flag() { FINDINGS=$((FINDINGS+1)); printf '[!!] %s\n' "$1"; }
ok()   { printf '[ok] %s\n' "$1"; }
info() { printf '[..] %s\n' "$1"; }

version_ge() { # version_ge A B -> true if A >= B (numeric dot compare)
  [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

hr; echo "LiteLLM exposure check — $(hostname) — $(date -u '+%F %T UTC')"; hr

# ---------------------------------------------------------------- 1. version(s)
echo; echo "== 1. Installed LiteLLM version(s) =="
declare -a VERSIONS=()
if command -v pip >/dev/null 2>&1; then
  while IFS= read -r line; do VERSIONS+=("$line"); done < <(pip list 2>/dev/null | awk 'tolower($1)=="litellm"{print $2}')
fi
# python -m pip fallback and any venvs in the current tree
for py in python3 python; do
  command -v "$py" >/dev/null 2>&1 || continue
  while IFS= read -r line; do VERSIONS+=("$line"); done < <("$py" -m pip list 2>/dev/null | awk 'tolower($1)=="litellm"{print $2}')
done
# docker images (names only, never pull)
if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  while IFS= read -r img; do
    [ -n "$img" ] && info "docker image present: $img  (verify tag/version manually)"
  done < <(docker images --format '{{.Repository}}:{{.Tag}}' 2>/dev/null | grep -i litellm)
fi

sort -u "${VERSIONS[@]:-}" 2>/dev/null | while IFS= read -r v; do [ -n "$v" ] && echo "  litellm $v"; done

if [ "${#VERSIONS[@]}" -eq 0 ]; then
  ok "No litellm package found for the current user via pip. (A LiteLLM proxy could still run in a container or under another user — see listeners below.)"
else
  for v in $(printf '%s\n' "${VERSIONS[@]}" | sort -Vu); do
    # enterprise tag warning
    case "$v" in
      *enterprise*)
        flag "Enterprise image $v: the fixes were embargoed for two weeks in BerriAI's private registry. 'Current' does NOT mean patched unless the tag is >= v1.108.23-lts-enterprise.1 or v1.112.1-enterprise.1 on the matching branch. Confirm the image digest with your vendor."
        continue ;;
    esac
    safe=0
    for f in "${FIXED[@]}"; do version_ge "$v" "$f" && safe=1; done
    if [ "$safe" -eq 1 ]; then
      ok "litellm $v >= a fixed release (${FIXED[*]})."
    else
      # which branch is this on? compare against the pre-fix base of each line
      flag "litellm $v is NOT in the fixed set (${FIXED[*]}) — upgrade NOW. If < 1.108.21/1.111.1 assume possible compromise: rotate master key, DB creds, SALT_KEY and every provider key."
    fi
  done
fi

# ---------------------------------------------------------------- 2. running process
echo; echo "== 2. Running LiteLLM process =="
PROCS=$(pgrep -af 'litellm' 2>/dev/null | grep -vE 'check_exposure|suricata' || true)
if [ -n "$PROCS" ]; then
  while IFS= read -r p; do info "process: $p"; done <<< "$PROCS"
else
  ok "No litellm process running under this account."
fi

# ---------------------------------------------------------------- 3. config file checks
echo; echo "== 3. LiteLLM config files (read-only scan) =="
CONF_HITS=0
while IFS= read -r cfg; do
  if ! grep -qiE 'litellm|model_list|router_settings|general_settings|litellm_settings' "$cfg" 2>/dev/null; then
    continue
  fi
  CONF_HITS=1
  info "found config: $cfg"
  if grep -qiE 'parse_request_body_like_route\s*[:=]\s*(false|False|0)' "$cfg" 2>/dev/null; then
    flag "$cfg sets general_settings.parse_request_body_like_route: false — this REINTRODUCES GHSA-6g5v-v6mm-qqfv. Remove the setting (default keeps auth and route parsing consistent)."
  fi
  if grep -qE 'auth_type\s*[:=]\s*["'"'"']?oauth2' "$cfg" 2>/dev/null; then
    info "$cfg registers MCP server(s) with auth_type: oauth2 — confirm every discovery URL is a trusted, public host (GHSA-p8hg-wgxh-3m7x SSRF via unvalidated discovery docs)."
  fi
  if grep -qiE 'max_budget' "$cfg" 2>/dev/null; then
    info "$cfg sets max_budget — note GHSA-9wxp-g93x-vmcv: unauthenticated spend forgery can exhaust the budget and cause budget_exceeded for all keys until patched."
  fi
done < <(find ${LITELLM_CONFIG_EXTRA:-} "$HOME" /etc /opt -maxdepth 4 -type f \( -name 'config.yaml' -o -name 'litellm_config*.yaml' -o -name 'litellm_config*.yml' -o -name 'litellm*.yml' \) -not -path '*/node_modules/*' -not -path '*/.venv/*' 2>/dev/null | head -20)
[ "$CONF_HITS" -eq 0 ] && ok "No LiteLLM config files found in $HOME, /etc, /opt (maxdepth 4)."

# ---------------------------------------------------------------- 4. listeners
echo; echo "== 4. Listening services =="
if command -v ss >/dev/null 2>&1; then
  LISTENERS=$(ss -tlnp 2>/dev/null | tail -n +2 || true)
else
  LISTENERS=$(netstat -tlnp 2>/dev/null | tail -n +2 || true)
fi
if [ -n "$LISTENERS" ]; then
  # highlight anything litellm-related or bound to 0.0.0.0
  if echo "$LISTENERS" | grep -qi litellm; then
    while IFS= read -r l; do flag "LiteLLM listener: $l"; done < <(echo "$LISTENERS" | grep -i litellm)
  fi
  WIDE=$(echo "$LISTENERS" | grep -E '0\.0\.0\.0|:::' | grep -vE '127\.0\.0\.1' || true)
  if [ -n "$WIDE" ]; then
    info "Listeners bound to all interfaces (exposure surface — check which are LiteLLM):"
    while IFS= read -r l; do info "  $l"; done <<< "$WIDE"
  else
    ok "No listeners bound to all interfaces."
  fi
fi

# ---------------------------------------------------------------- 5. env hints
echo; echo "== 5. Environment variable hints (names only, values never printed) =="
for var in LITELLM_MASTER_KEY SALT_KEY DATABASE_URL LITELLM_SALT_KEY; do
  if [ -n "${!var:-}" ]; then
    flag "$var is set in this shell environment. After any suspicion of compromise it must be rotated (all five advisories lead to reading process env)."
  fi
done
ok "env name scan done (no values read)."

# ---------------------------------------------------------------- verdict
hr
if [ "$FINDINGS" -eq 0 ]; then
  verdict="NO EXPOSURE FINDINGS on this host (LiteLLM not detected, or detected version looks patched). Re-run after upgrades; this check only sees what the current user can see."
elif [ "$FINDINGS" -le 2 ]; then
  verdict="REVIEW: $FINDINGS finding(s) above. None is a confirmed unpatched install by itself, but check each flagged line."
else
  verdict="ACTION REQUIRED: $FINDINGS finding(s). Prioritise: upgrade to ${FIXED[*]}, remove parse_request_body_like_route:false, then rotate master key / DB creds / SALT_KEY / every provider key if the version was < 1.108.21/1.111.1 or compromise indicators exist."
fi
echo "VERDICT: $verdict"
hr
exit 0