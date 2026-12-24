#!/usr/bin/env bash
# test_detections.sh — read-only syntax checks for detections/ in this kit.
#   1. Sigma rules: parse as YAML and carry the fields a SIEM importer needs.
#   2. Suricata rules: must LOAD in `suricata -T` (the only real authority on
#      rule syntax). If no suricata binary is present the test is SKIPPED, not
#      silently passed. Test mode never touches the network and never runs a
#      rule against live traffic; it only compiles the rules.
set -euo pipefail
cd "$(dirname "$0")/.."

pass=0; fail=0; skip=0
ok()   { echo "PASS: $1"; pass=$((pass+1)); }
bad()  { echo "FAIL: $1"; fail=$((fail+1)); }
skipped() { echo "SKIP: $1"; skip=$((skip+1)); }

echo "### 1) Sigma rules (YAML parse + required fields)"
if python3 -c "import yaml" 2>/dev/null; then
  while IFS= read -r rule; do
    if python3 - "$rule" <<'PY'
import sys, yaml
f = sys.argv[1]
d = yaml.safe_load(open(f))
assert isinstance(d, dict), "top level is not a mapping"
for field in ("title", "id", "logsource", "detection"):
    assert d.get(field), "missing required field: %s" % field
assert d.get("detection"), "empty detection block"
PY
    then ok "$(basename "$rule") is valid YAML with title/id/logsource/detection"
    else bad "$(basename "$rule") failed YAML/field check"
    fi
  done < <(find detections -name '*.sigma' | sort)
else
  skipped "pyyaml not installed — Sigma YAML check not run"
fi

echo
echo "### 2) Suricata rules (compile with suricata -T)"
if command -v suricata >/dev/null 2>&1; then
  # -T = test mode (compile config + rules, then exit). -l = writable log dir,
  # which we point at a temp dir so no root-owned /var/log is needed.
  logdir="$(mktemp -d)"
  trap 'rm -rf "$logdir"' EXIT
  log="$logdir/testmode.log"
  if suricata -T -v -l "$logdir" -S detections/webcontent-origin-allowlist.suricata.rules \
       >"$log" 2>&1; then
    ok "suricata -T loaded detections/webcontent-origin-allowlist.suricata.rules"
  else
    bad "suricata -T rejected the rules file — see $(tail -5 "$log" | tr '\n' ' ')"
    echo "--- last 15 lines of the test run ---"
    tail -15 "$log"
  fi
  if grep -q "Configuration provided was successfully loaded" "$log"; then
    ok "suricata reported a successful config load"
  else
    bad "suricata did not report a successful config load"
  fi
  # "0 rules failed" is the real gate: a bad pcre or typo kills the whole file.
  if grep -Eq "3 rules successfully loaded, 0 rules failed" "$log"; then
    ok "suricata loaded 3/3 rules, 0 failed"
  else
    bad "rule load count not as expected (want '3 rules successfully loaded, 0 rules failed'): $(grep -E 'rule files processed' "$log" | tail -1)"
  fi
else
  skipped "suricata not installed — rule compile check not run (install suricata to enable)"
fi

echo
echo "### 3) Files the README/FORESIGHT name all exist"
for f in FORESIGHT.md check.sh tests/test_check.sh tests/test_detections.sh \
         detections/electron-untrusted-content-to-shell.sigma \
         detections/electron-app-dir-write.sigma \
         detections/electron-exposure.hunt.sql \
         detections/webcontent-origin-allowlist.suricata.rules \
         samples/old-app/resources/package.json \
         samples/new-app/resources/package.json; do
  if [[ -f "$f" ]]; then ok "present: $f"; else bad "MISSING: $f"; fi
done

echo
if [[ "$fail" -eq 0 ]]; then
  echo "ALL DETECTION TESTS PASSED ($pass passed, $skip skipped)"
  exit 0
else
  echo "$fail DETECTION TEST(S) FAILED ($pass passed, $skip skipped)"
  exit 1
fi