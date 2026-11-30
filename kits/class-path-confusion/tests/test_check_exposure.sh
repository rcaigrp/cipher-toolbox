#!/bin/bash
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
cat > "$TMP/app.java" <<'X'
String raw = request.getRequestURI();
String p = request.getPathInfo();
X
out="$(bash "$ROOT/check_exposure.sh" "$TMP")"
echo "$out" | grep -q getRequestURI || { echo "FAIL: did not flag getRequestURI"; exit 1; }
echo "$out" | grep -q getPathInfo || { echo "FAIL: did not flag getPathInfo"; exit 1; }
if bash "$ROOT/check_exposure.sh" "$TMP/does-not-exist" >/dev/null 2>&1; then echo "FAIL: expected non-zero exit for missing target"; exit 1; fi
echo "PASS: check_exposure.sh flags raw-path patterns and errors on missing target"
