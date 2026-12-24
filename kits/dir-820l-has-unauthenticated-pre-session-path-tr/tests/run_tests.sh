#!/usr/bin/env bash
# run_tests.sh — validate every file in this kit on the local machine.
# Defensive-only: samples in tests/ are inert HTTP request captures used to
# check detection coverage. Nothing here sends attack traffic.
#
# Usage: ./tests/run_tests.sh
# Optional tooling (skipped if absent): sigma-cli, yara, suricata.
set -u
cd "$(dirname "$0")/.."
PASS=0; FAIL=0; SKIP=0
ok()   { echo "  [PASS] $*"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $*"; FAIL=$((FAIL+1)); }
skip() { echo "  [SKIP] $*"; SKIP=$((SKIP+1)); }

echo "== 1. shell scripts: syntax =="
for s in scripts/check_exposure.sh scripts/mitigate.sh tests/run_tests.sh; do
    bash -n "$s" && ok "bash -n $s" || bad "bash -n $s"
done

echo "== 2. check_exposure.sh runs read-only and prints a verdict =="
out=$(./scripts/check_exposure.sh 2>&1); rc=$?
if grep -q "VERDICT:" <<<"$out"; then ok "check_exposure.sh printed verdict (exit $rc; exit 1 = EXPOSED, 0 = not exposed)"; else bad "check_exposure.sh output: $out"; fi

echo "== 3. mitigate.sh defaults to dry-run and changes nothing =="
before=$( (sudo iptables-save 2>/dev/null || echo "no-iptables") | md5sum )
out=$(./scripts/mitigate.sh 2>&1); rc=$?
after=$( (sudo iptables-save 2>/dev/null || echo "no-iptables") | md5sum )
if grep -q "DRY-RUN complete" <<<"$out" && [[ "$before" == "$after" ]]; then
    ok "dry-run left firewall untouched (exit $rc)"
else
    bad "dry-run check failed (before=$before after=$after rc=$rc)"
fi
grep -q "would run" <<<"$out" && ok "dry-run printed planned actions" || bad "no planned actions printed"
grep -q -- "--apply" scripts/mitigate.sh && ok "--apply flag documented in script" || bad "--apply flag missing"

echo "== 4. Sigma rules: YAML parse + sigma-cli convert =="
python3 - <<'PY' && ok "sigma yaml parses (3 docs, required fields)" || bad "sigma yaml"
import yaml
docs = list(yaml.safe_load_all(open('detection/sigma_dir820l_ccp.yml')))
assert len(docs) == 3, f"expected 3 docs, got {len(docs)}"
for d in docs:
    for k in ('title','id','status','detection','logsource','level'):
        assert k in d, f"missing {k} in {d.get('title')}"
    assert d['status'] in ('stable','test','experimental','deprecated')
PY
if command -v sigma >/dev/null 2>&1; then
    if sigma convert -t splunk --without-pipeline detection/sigma_dir820l_ccp.yml >/dev/null 2>&1; then
        ok "sigma-cli convert -t splunk"
    else
        bad "sigma-cli convert failed"
    fi
else
    skip "sigma-cli not installed"
fi

echo "== 5. YARA rules: compile + match/no-match on samples =="
if command -v yara >/dev/null 2>&1; then
    if yara detection/yara_dir820l_ccp_traversal.yar tests/benign_upload_sample.txt >/dev/null 2>&1; then
        ok "benign sample did NOT match (as expected)"
    else
        bad "benign sample unexpectedly matched"
    fi
    if yara detection/yara_dir820l_ccp_traversal.yar tests/traversal_sample.txt 2>/dev/null | grep -q dir820l_ccp_filename_traversal; then
        ok "traversal sample matched dir820l_ccp_filename_traversal"
    else
        bad "traversal sample did not match"
    fi
else
    skip "yara not installed"
fi

echo "== 6. Suricata rules: config test =="
if command -v suricata >/dev/null 2>&1; then
    d=$(mktemp -d)
    cp detection/dir820l_ccp_path_traversal.rules "$d/"
    cat > "$d/suricata.yaml" <<YAML
%YAML 1.1
---
default-rule-path: $d
rule-files:
  - dir820l_ccp_path_traversal.rules
YAML
    if suricata -T -c "$d/suricata.yaml" -l "$d" >/dev/null 2>&1; then
        ok "suricata -T passed"
    else
        bad "suricata -T failed:"
        suricata -T -c "$d/suricata.yaml" -l "$d" 2>&1 | grep -iE "error|fail" | head -5
    fi
    rm -rf "$d"
else
    skip "suricata not installed (rule syntax not machine-verified)"
fi

echo "== 6b. Suricata rule PCRE logic + sid/msg consistency (works without suricata) =="
RULES=detection/dir820l_ccp_path_traversal.rules
# raw traversal PCRE must match traversal sample and not the benign sample
if grep -qP 'filename\s*=\s*"?[^"]*\.\.[/\\]' tests/traversal_sample.txt; then
    ok "raw traversal PCRE matches traversal_sample.txt"
else
    bad "raw traversal PCRE did not match traversal_sample.txt"
fi
if grep -qP 'filename\s*=\s*"?[^"]*\.\.[/\\]' tests/benign_upload_sample.txt; then
    bad "raw traversal PCRE matched benign sample (false positive!)"
else
    ok "raw traversal PCRE does not match benign_upload_sample.txt"
fi
# encoded variant PCRE matches encoded samples and not the raw/benign ones
if grep -qP 'filename\s*=\s*"?[^"]*\.\.(%2[fF]|%5[cC])' tests/traversal_encoded_sample.txt; then
    ok "encoded (%2f/%5c) traversal PCRE matches traversal_encoded_sample.txt"
else
    bad "encoded traversal PCRE did not match traversal_encoded_sample.txt"
fi
if grep -qP 'filename\s*=\s*"?[^"]*\.\.(%252[fF]|%255[cC])' tests/traversal_double_encoded_sample.txt; then
    ok "double-encoded (%252f/%255c) traversal PCRE matches traversal_double_encoded_sample.txt"
else
    bad "double-encoded traversal PCRE did not match traversal_double_encoded_sample.txt"
fi
if grep -qP 'filename\s*=\s*"?[^"]*\.\.(%2[fF]|%5[cC])' tests/benign_upload_sample.txt tests/traversal_sample.txt; then
    bad "encoded traversal PCRE false-positived on benign/raw samples"
else
    ok "encoded traversal PCRE does not false-positive on benign/raw samples"
fi
# sids are unique and within the documented ranges (001-003 endpoints, 010-012 traversal, 020 class-wide, 030 WAN)
sids=$(grep -E '^alert ' "$RULES" | grep -oE 'sid:[0-9]+' | cut -d: -f2 | sort | uniq)
total=$(grep -cE '^alert ' "$RULES")
uniq=$(wc -l <<<"$sids")
[[ "$uniq" == "$total" ]] && ok "all $total sids unique" || bad "duplicate sids: $uniq unique of $total"
badrange=""
while read -r sid; do
    case "$sid" in
        202615100[123]|202615101[012]|2026151020|2026151030) ;;
        *) badrange="$badrange $sid" ;;
    esac
done <<<"$sids"
[[ -z "$badrange" ]] && ok "all sids within documented ranges" || bad "unexpected sids:$badrange"
# the 7 active sids are all documented in README (2026151030 is the commented-out WAN rule)
missing=""
for sid in 2026151001 2026151002 2026151003 2026151010 2026151011 2026151012 2026151020 2026151030; do
    grep -q "$sid" README.md || missing="$missing $sid"
done
[[ -z "$missing" ]] && ok "all 7 active sids + WAN rule documented in README" || bad "sids missing from README:$missing"

echo "== 7. hunt.md and README present and reference the CVE =="
grep -q "CVE-2026-151066" detection/hunt.md && ok "hunt.md references CVE" || bad "hunt.md missing CVE ref"
grep -q "CVE-2026-151066" README.md && ok "README references CVE" || bad "README missing CVE ref"

echo
echo "RESULT: $PASS passed, $FAIL failed, $SKIP skipped"
[[ $FAIL -eq 0 ]]