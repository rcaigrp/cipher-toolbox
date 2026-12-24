#!/usr/bin/env bash
# tests/run_tests.sh — validate every file in this kit on THIS machine.
# Defensive only: no packets are sent, no exploit code exists or is run.
set -u
cd "$(dirname "$0")/.."
KIT="$(pwd)"
VENV="$KIT/.venv"
PASS=0; FAIL=0
ok()   { echo "PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

echo "== 1. shell scripts: syntax =="
bash -n check_exposure.sh && ok "check_exposure.sh syntax" || bad "check_exposure.sh syntax"
bash -n mitigate.sh       && ok "mitigate.sh syntax"       || bad "mitigate.sh syntax"

echo "== 2. run scripts (read-only / dry-run) =="
bash check_exposure.sh >/tmp/exposure_out.txt 2>&1; rc=$?
if [ $rc -eq 0 ] || [ $rc -eq 1 ]; then ok "check_exposure.sh ran (exit $rc: 0=patched/none, 1=exposed)"; else bad "check_exposure.sh exit $rc"; fi
grep -q "VERDICT" /tmp/exposure_out.txt && ok "check_exposure.sh prints a verdict" || bad "no verdict line"

bash mitigate.sh >/tmp/mitigate_out.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "mitigate.sh dry-run exit 0" || bad "mitigate.sh dry-run exit $rc"
grep -qi "DRY-RUN" /tmp/mitigate_out.txt && ok "mitigate.sh reports DRY-RUN mode" || bad "missing DRY-RUN marker"
# confirm dry-run changed nothing: no kit table present afterwards
if command -v nft >/dev/null 2>&1; then
  nft list tables 2>/dev/null | grep -q "cipher_cve_2026_98432" \
    && bad "dry-run created an nft table (should not)" \
    || ok "dry-run created no nft table"
else
  echo "SKIP: nft not installed here (dry-run only prints rules; apply path untested on this box)"
fi

echo "== 2b. usage / --help contracts =="
bash check_exposure.sh --help >/tmp/ce_help.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "check_exposure.sh --help exit 0" || bad "check_exposure.sh --help exit $rc"
grep -qi -- "--help" /tmp/ce_help.txt && ok "check_exposure.sh --help documents itself" || bad "no --help text"

bash mitigate.sh --help >/tmp/mit_help.txt 2>&1; rc=$?
[ $rc -eq 0 ] && ok "mitigate.sh --help exit 0" || bad "mitigate.sh --help exit $rc"
grep -qi -- "--apply" /tmp/mit_help.txt && ok "mitigate.sh --help documents --apply" || bad "--help does not mention --apply"

bash check_exposure.sh --bogus-arg >/dev/null 2>&1; rc=$?
[ $rc -eq 2 ] && ok "check_exposure.sh rejects bad arg (exit 2)" || bad "check_exposure.sh bad-arg exit $rc (want 2)"
bash mitigate.sh --bogus-arg >/dev/null 2>&1; rc=$?
[ $rc -eq 2 ] && ok "mitigate.sh rejects bad arg (exit 2)" || bad "mitigate.sh bad-arg exit $rc (want 2)"

if [ -x tests/test_version_logic.sh ]; then
  echo "== 2c. version-verdict regression suite =="
  bash tests/test_version_logic.sh >/tmp/version_tests.txt 2>&1; rc=$?
  [ $rc -eq 0 ] && ok "test_version_logic.sh all cases pass" || bad "test_version_logic.sh exit $rc"
  tail -2 /tmp/version_tests.txt | head -1
fi

echo "== 3. Sigma rules =="
if [ -x "$VENV/bin/sigma" ]; then
  for f in detection/*.yml; do
    if "$VENV/bin/sigma" check "$f" >/tmp/sigma_out.txt 2>&1; then
      ok "sigma check $f"
    else
      bad "sigma check $f"; sed -n '1,5p' /tmp/sigma_out.txt
    fi
  done
else
  echo "SKIP: no sigma in $VENV (run: uv pip install sigma-cli in kit .venv)"
fi

echo "== 4. YARA rules =="
if [ ! -x "$VENV/bin/python" ]; then
  echo "SKIP: no .venv (recreate: uv venv $VENV && uv pip install yara-python, then rerun)"
else
"$VENV/bin/python" - "$KIT" <<'PYEOF'
import sys, yara
kit = sys.argv[1]
try:
    rules = yara.compile(f"{kit}/detection/cve_2026_98432.yar")
    print("PASS: yara compiles cve_2026_98432.yar")
except Exception as e:
    print(f"FAIL: yara compile: {e}"); sys.exit(1)
m = rules.match(f"{kit}/tests/fake_kasan_report.log")
names = [r.rule for r in m]
if any("kasan" in n.lower() for n in names):
    print("PASS: KASAN rule matches fake oops report")
else:
    print(f"FAIL: KASAN rule did not match fake report (matched: {names})"); sys.exit(1)
m2 = rules.match(f"{kit}/README.md")
if any("identifier" in r.rule.lower() for r in m2):
    print("PASS: identifier rule matches README (mentions the CVE id)")
else:
    print("FAIL: identifier rule did not match README"); sys.exit(1)
PYEOF
[ $? -eq 0 ] || bad "yara tests"
fi

echo "== 5. Suricata rules: syntax via -T (test mode) =="
if command -v suricata >/dev/null 2>&1; then
  cp detection/cve_2026_98432.rules /tmp/cve202698432.rules
  mkdir -p /tmp/suricata_test
  { echo "%YAML 1.1"; echo "---"
    echo "default-rule-path: /tmp"
    echo "rule-files:"
    echo "  - cve202698432.rules"
    echo "vars:"
    echo "  address-groups:"
    echo "    HOME_NET: \"[192.168.1.0/24]\""
    echo "    EXTERNAL_NET: \"!\$HOME_NET\""
  } > /tmp/suricata_full.yaml
  if suricata -T -c /tmp/suricata_full.yaml -l /tmp/suricata_test >/tmp/suricata_T_out.txt 2>&1; then
    ok "suricata -T accepts detection/cve_2026_98432.rules"
  else
    bad "suricata -T rejected the rules"; tail -20 /tmp/suricata_T_out.txt
  fi
else
  echo "SKIP: suricata not installed"
fi

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ $FAIL -eq 0 ]
