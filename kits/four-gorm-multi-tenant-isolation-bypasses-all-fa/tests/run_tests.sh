#!/usr/bin/env bash
# run_tests.sh -- test the kit's scripts and validate the detection rules,
# all on this machine only. Exits non-zero on any failure.
set -u
cd "$(dirname "$0")/.."
KIT=$(pwd)
FAIL=0
pass() { echo "PASS: $1"; }
fail() { echo "FAIL: $1"; FAIL=1; }

echo "=== 1. Python syntax ==="
python3 -m py_compile check_exposure.py mitigate.py \
  && pass "py_compile check_exposure.py mitigate.py" || fail "py_compile"

echo "=== 2. check_exposure.py on affected fixture (expect exit 1 / AFFECTED) ==="
OUT=$(python3 check_exposure.py --search-path tests/fixtures/affected_app 2>&1); RC=$?
[ $RC -eq 1 ] && pass "exit code 1" || fail "exit code was $RC, expected 1"
echo "$OUT" | grep -q "AFFECTED" && pass "flags affected version" || fail "did not flag affected version"
echo "$OUT" | grep -q "SubDomainTenantResolver" && pass "flags risky tenant config" || fail "missed tenant config flag"

echo "=== 3. check_exposure.py on patched fixture (expect exit 0) ==="
OUT=$(python3 check_exposure.py --search-path tests/fixtures/patched_app 2>&1); RC=$?
[ $RC -eq 0 ] && pass "exit code 0" || fail "exit code was $RC, expected 0"
echo "$OUT" | grep -q "VERDICT: no affected" && pass "clean verdict" || fail "verdict wrong"

echo "=== 4. check_exposure.py read-only guarantee (mtimes unchanged) ==="
BEFORE=$(find tests/fixtures -type f -exec stat -c '%n %Y' {} \; | sort)
python3 check_exposure.py --search-path tests/fixtures >/dev/null 2>&1
AFTER=$(find tests/fixtures -type f -exec stat -c '%n %Y' {} \; | sort)
[ "$BEFORE" = "$AFTER" ] && pass "no files modified" || fail "files changed!"

echo "=== 5. mitigate.py dry-run (expect no writes) ==="
rm -rf tests/fixtures/affected_app/mitigation-staging
OUT=$(python3 mitigate.py --app-dir tests/fixtures/affected_app 2>&1); RC=$?
[ $RC -eq 0 ] && pass "exit code 0" || fail "exit code was $RC"
echo "$OUT" | grep -q "version bump in .*build.gradle: 7.0.17 -> 7.0.18" && pass "proposes 7.0.17 -> 7.0.18" || fail "no version bump proposed"
[ ! -e tests/fixtures/affected_app/mitigation-staging ] && pass "dry-run wrote nothing" || fail "dry-run created staging dir"

echo "=== 6. mitigate.py --apply (staged files only, originals untouched) ==="
BEFORE=$(md5sum tests/fixtures/affected_app/build.gradle)
OUT=$(python3 mitigate.py --app-dir tests/fixtures/affected_app --apply 2>&1); RC=$?
[ $RC -eq 0 ] && pass "exit code 0" || fail "exit code was $RC"
AFTER=$(md5sum tests/fixtures/affected_app/build.gradle)
[ "$BEFORE" = "$AFTER" ] && pass "original build.gradle untouched" || fail "original was modified!"
ST=tests/fixtures/affected_app/mitigation-staging
[ -f "$ST/build.gradle.proposed" ] && pass "staged build.gradle.proposed" || fail "missing staged build file"
grep -q "7.0.18" "$ST/build.gradle.proposed" && pass "staged file has 7.0.18" || fail "staged version wrong"
grep -qE "^[^/]*grailsVersion = .7\.0\.17." "$ST/build.gradle.proposed" && fail "old grailsVersion still in staged file" || pass "grailsVersion bumped in staged file"
[ -f "$ST/FailClosedTenantResolver.groovy" ] && pass "staged tenant hardening template" || fail "missing hardening template"
[ -f "$ST/nginx-host-reject.conf" ] && pass "staged nginx snippet" || fail "missing nginx snippet"

echo "=== 7. Sigma rules: sigma check (structural validation) ==="
if [ -x .venv/bin/sigma ]; then
  for f in detection/sigma/*.yml; do
    .venv/bin/sigma check "$f" >/dev/null 2>&1 \
      && pass "sigma check ok: $f" || fail "sigma check: $f"
  done
else
  echo "SKIP: sigma-cli not installed (run: uv pip install 'sigma-cli[splunk]' in kit venv)"
fi

echo "=== 8. YARA rule compiles + matches fixture ==="
if .venv/bin/python -c "import yara" 2>/dev/null; then
  .venv/bin/python - <<'EOF' && pass "yara compile+match" || fail "yara compile/match"
import yara
r = yara.compile(filepath="detection/yara/grails_gorm_tenancy.yar")
m = r.match(filepath="tests/fixtures/affected_app/build.gradle")
assert m, "expected a match on affected fixture"
names = {x.rule for x in m}
assert "Grails_Risky_Tenant_Config" in names, "expected Grails_Risky_Tenant_Config match"
m2 = r.match(filepath="tests/fixtures/patched_app/build.gradle")
assert not any(x.rule == "Grails_Risky_Tenant_Config" for x in m2), "patched fixture should not match tenant-config rule"
EOF
else
  echo "SKIP: yara-python not installed (run: uv pip install yara-python in kit venv)"
fi

echo "=== 9. Suricata rule syntax (if suricata available) ==="
if command -v suricata >/dev/null 2>&1; then
  cp detection/suricata/grails_tenant_bypass_host.rules /tmp/kit_test.rules
  mkdir -p /tmp/kit_suricata_test
  suricata -T -S /tmp/kit_test.rules -l /tmp/kit_suricata_test >/dev/null 2>&1 \
    && pass "suricata -T accepted rules" || fail "suricata -T rejected rules"
  rm -f /tmp/kit_test.rules
else
  echo "SKIP: suricata not installed on this machine (rules reviewed by hand; see README)"
fi

echo
if [ $FAIL -eq 0 ]; then echo "ALL TESTS PASSED"; else echo "SOME TESTS FAILED"; fi
exit $FAIL
