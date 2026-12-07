#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/bad.yar" <<'Y'
rule X { condition: $nope }
Y
cat > "$TMP/bad.yml" <<'Y'
not_a_mapping: [ this ]
Y
if python3 rule_linter.py "$TMP" >/dev/null 2>&1; then
  echo "FAIL: bad rules passed"; exit 1
fi
echo "PASS: errors caught"
