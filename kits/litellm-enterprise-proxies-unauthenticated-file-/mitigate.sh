#!/bin/bash
# Dry-run by default. Use --apply to actually write/change.
set -u
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
HOW="DRY-RUN"; [ "$APPLY" = 1 ] && HOW="APPLY"
echo "== LiteLLM CVE-2026-145672 hardening ($HOW) =="

echo "[1] Inventory: confirm Enterprise-licensed proxies and their versions."
echo "    Action: list deployments; upgrade to 1.103.10 / 1.104.8 / 1.105.6 / 1.106.5+."

echo "[2] Edge filter: reject/strip POST bodies containing callback keys."
cat <<'EDGE'
    Recommended JSON keys to reject/strip in LLM-route POST bodies:
      standard_callback_dynamic_params, gcs_path_service_account,
      callbacks, success_callback, failure_callback
EDGE
if [ "$APPLY" = 1 ]; then
  echo "    (edge rules live in your gateway/WAF; this script does NOT rewrite your config)"
else
  echo "    (dry-run: would add gateway/WAF rule to block those keys)"
fi

echo "[3] Egress restriction: allow proxy to reach only configured provider endpoints."
if [ "$APPLY" = 1 ]; then
  echo "    (firewall/egress policy is out-of-band; verify with your network owner)"
else
  echo "    (dry-run: would tighten egress allowlist)"
fi

echo "[4] Key rotation if compromise suspected."
echo "    Rotate LITELLM_MASTER_KEY and provider API keys; move master key to a secret manager."
echo "    Set/refresh a separate LITELLM_SALT_KEY as defense in depth."

echo "[5] Detection: review logs for LLM-route POSTs containing the callback keys."
echo "    See hunt.md and detect.yml."

echo "== done ($HOW) =="
