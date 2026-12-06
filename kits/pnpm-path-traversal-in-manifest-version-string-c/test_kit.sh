#!/bin/bash
# Simple test harness for pnpm kit
set -euo pipefail
cd "$(dirname "$0")"
TMP=$(mktemp -d)
pass=0; fail=0
ok(){ echo "PASS: $1"; pass=$((pass+1)); }
bad(){ echo "FAIL: $1"; fail=$((fail+1)); }

bash -n check_exposure.sh && bash -n mitigate.sh && ok "shell scripts parse" || bad "shell scripts parse"

# yara detects traversal in sample
printf '{"name":"evil","version":"1.0.0/../../evil"}' > "$TMP/bad.json"
if [ -n "$(yara detection/pnpm_traversal.yar "$TMP/bad.json" 2>/dev/null)" ]; then ok "yara flags traversal version"; else bad "yara flags traversal version"; fi

# yara does not flag clean version
printf '{"name":"ok","version":"1.2.3"}' > "$TMP/good.json"
if [ -n "$(yara detection/pnpm_traversal.yar "$TMP/good.json" 2>/dev/null)" ]; then bad "yara falsely flags clean version"; else ok "yara clean on normal version"; fi

# exposure script runs (exit 2 expected when pnpm absent)
set +e
out=$(bash check_exposure.sh 2>&1); code=$?
set -e
[[ "$out" == *"VERDICT"* ]] && ok "check_exposure prints verdict" || bad "check_exposure verdict"

# mitigate dry run runs
out=$(bash mitigate.sh 2>&1)
[[ "$out" == *"Dry run"* ]] && ok "mitigate dry run" || bad "mitigate dry run"

# README files exist
for f in check_exposure.sh mitigate.sh detection/hunt.md detection/pnpm_suspicious.rules detection/pnpm_traversal.yar detection/pnpm_version_traversal.yml; do
  [ -f "$f" ] && ok "README file exists: $f" || bad "missing: $f"
done

rm -rf "$TMP"
echo "--- $pass passed, $fail failed"
[ "$fail" -eq 0 ]
