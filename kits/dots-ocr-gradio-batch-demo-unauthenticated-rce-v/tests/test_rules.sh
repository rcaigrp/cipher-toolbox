#!/usr/bin/env bash
# Syntax-check the kit's Suricata rules with the local suricata binary.
# Defensive tooling only: `suricata -T` validates the rule file and loads it;
# it does not run a sensor and touches no network.
#
#   tests/test_rules.sh [path/to/suricata.yaml]
#
# Exit 0 = rules parse and load, 1 = they do not, 2 = suricata not installed.
set -u

KIT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RULES="$KIT/detection/suricata/cve-2026-160205.rules"
YAML="${1:-}"

if ! command -v suricata >/dev/null 2>&1; then
  echo "suricata not installed on this machine: SKIP (rules not syntax-checked)"
  exit 2
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cat > "$TMP/suricata.yaml" <<'YAML'
%YAML 1.1
---
default-log-dir: SURICATA_TMP/logs
stats:
  enabled: no
outputs:
  - eve-log:
      enabled: no
default-rule-path: SURICATA_TMP
rule-files:
  - cve-2026-160205.rules
classification-file: /etc/suricata/classification.config
reference-config-file: /etc/suricata/reference.config
vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]"
    EXTERNAL_NET: "!$HOME_NET"
YAML
sed -i "s|SURICATA_TMP|$TMP|g" "$TMP/suricata.yaml"

if [ -n "$YAML" ]; then
  echo "==> validating rules with: suricata -T -c $YAML (rules: $RULES)"
  cp "$RULES" "$(dirname "$YAML")/cve-2026-160205.rules" 2>/dev/null || true
  suricata -T -c "$YAML" -S "$RULES"
  rc=$?
else
  if [ ! -f /etc/suricata/suricata.yaml ]; then
    echo "==> no /etc/suricata/suricata.yaml; using a minimal generated config in $TMP"
    suricata -T -c "$TMP/suricata.yaml"
    rc=$?
  else
    echo "==> validating with the system config: suricata -T -c /etc/suricata/suricata.yaml"
    suricata -T -c /etc/suricata/suricata.yaml -S "$RULES"
    rc=$?
  fi
fi

if [ "$rc" -eq 0 ]; then
  echo "OK: rules loaded with no parse errors (suricata $(suricata --build-info 2>/dev/null | head -1 | awk '{print $4}'))"
else
  echo "FAIL: rule file did not validate (exit $rc)"
fi
exit "$rc"