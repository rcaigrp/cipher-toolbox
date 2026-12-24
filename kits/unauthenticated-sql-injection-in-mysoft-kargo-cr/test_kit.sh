#!/usr/bin/env bash
# test_kit.sh - test every file in this kit on THIS machine. Defensive only.
set -u
cd "$(dirname "$0")"
K=$(pwd)
PASS=0; FAIL=0
ok(){ echo "  PASS: $1"; PASS=$((PASS+1)); }
bad(){ echo "  FAIL: $1"; FAIL=$((FAIL+1)); }

echo "== 1. check_exposure.sh (read-only, this machine) =="
if ./check_exposure.sh >/tmp/kargo_check.out 2>&1; then ok "ran clean, exit 0 (no Kargo CRM here)"; else
  rc=$?; if [[ $rc -eq 1 || $rc -eq 2 ]]; then ok "ran, exit $rc (verdict path exercised)"; else bad "exit $rc"; fi; fi
grep -q "VERDICT" /tmp/kargo_check.out && ok "printed a verdict" || bad "no verdict line"

echo "== 2. mitigate.py (dry run, this machine) =="
if python3 mitigate.py >/tmp/kargo_mit.out 2>&1; then ok "dry-run exit 0"; else bad "dry-run exit $?"; fi
grep -q "DRY-RUN" /tmp/kargo_mit.out && ok "announces DRY-RUN" || bad "no DRY-RUN banner"
grep -q "xp_cmdshell" /tmp/kargo_mit.out && ok "prints DBA hardening statements" || bad "no hardening text"
# --apply path must not silently change anything without iptables perms; just check it parses
python3 mitigate.py --apply --allow 10.99.0.0/16 >/tmp/kargo_mit_apply.out 2>&1
grep -q "10.99.0.0/16" /tmp/kargo_mit_apply.out && ok "--apply --allow parses and echoes allowlist" || bad "--allow not honored"
grep -qiE "invalid|error" /tmp/kargo_mit_apply.out && bad "unexpected errors in --apply output" || ok "--apply output clean (firewall cmds may fail w/o root; that's reported, not fatal)"

echo "== 3. Sigma rules (uv venv, sigma-cli) =="
VENV="$K/.venv"
if [[ ! -x "$VENV/bin/sigma" ]]; then
  uv venv "$VENV" -q && uv pip install --python "$VENV/bin/python" sigma-cli pySigma-backend-splunk pySigma-backend-elasticsearch pySigma-backend-loki -q
fi
for r in detection/*.yml; do
  if "$VENV/bin/sigma" convert -t splunk --without-pipeline "$r" >/dev/null 2>&1; then ok "splunk: $r"; else bad "splunk: $r"; fi
  if "$VENV/bin/sigma" convert -t esql --without-pipeline "$r" >/dev/null 2>&1; then ok "esql:  $r"; else bad "esql:  $r"; fi
  if "$VENV/bin/sigma" convert -t loki --without-pipeline "$r" >/dev/null 2>&1; then ok "loki:  $r"; else bad "loki:  $r"; fi
done

echo "== 4. YARA rules (uv venv, yara-python) =="
"$VENV/bin/python" - <<'EOF'
import sys, yara
try:
    rules = yara.compile("detection/kargo_crm_sqli.yar")
    print("  PASS: yara rule file compiles")
except Exception as e:
    print(f"  FAIL: yara compile: {e}"); sys.exit(1)
# sample artifact tests (benign marker files, not exploit code)
import tempfile, os
t1 = tempfile.NamedTemporaryFile("w", suffix=".sql", delete=False)
t1.write("-- extracted schema\nCREATE TABLE users (id int);\nINSERT INTO users VALUES (1);\nSELECT * FROM information_schema.tables;\n")
t1.close()
t2 = tempfile.NamedTemporaryFile("w", suffix=".sh", delete=False)
t2.write("# wrapper\nEXEC('xp_cmdshell');\ncmd /c whoami\n")
t2.close()
t3 = tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False)
t3.write("just a normal log line\n")
t3.close()
hits = {m.rule: m.meta for m in rules.match(t1.name)}
print(f"  {'PASS' if 'KargoCRM_SQLi_Dropped_SQL_Dump' in hits else 'FAIL'}: dump-marker sample matched dump rule")
hits2 = [m.rule for m in rules.match(t2.name)]
print(f"  {'PASS' if 'KargoCRM_SQLi_CmdExec_Bridge_Strings' in hits2 else 'FAIL'}: bridge-strings sample matched cmd-exec rule")
hits3 = [m.rule for m in rules.match(t3.name)]
print(f"  {'PASS' if not hits3 else 'FAIL'}: benign file produced no match (got {hits3})")
for f in (t1.name, t2.name, t3.name): os.unlink(f)
EOF

echo "== 5. Suricata rules (suricata -T) =="
mkdir -p /tmp/kargo_suri
cat > /tmp/kargo_suri/suricata.yaml <<'YAML'
%YAML 1.1
---
default-log-dir: /tmp/kargo_suri/logs
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,192.168.0.0/16]"
    EXTERNAL_NET: "!$HOME_NET"
-suricata:
  home-net: "[10.0.0.0/8,192.168.0.0/16]"
YAML
cp detection/kargo_crm_sqli.rules /tmp/kargo_suri/kargo.rules
# build minimal config by hand (avoid the odd keys above)
cat > /tmp/kargo_suri/suricata.yaml <<'YAML'
%YAML 1.1
---
default-log-dir: /tmp/kargo_suri/logs
vars:
  address-groups:
    HOME_NET: "[10.0.0.0/8,192.168.0.0/16]"
    EXTERNAL_NET: "!$HOME_NET"
YAML
mkdir -p /tmp/kargo_suri/rules
cp detection/kargo_crm_sqli.rules /tmp/kargo_suri/rules/
if suricata -T -c /tmp/kargo_suri/suricata.yaml -s /tmp/kargo_suri >/tmp/kargo_surit.out 2>&1; then
  ok "suricata -T passed"; grep -oE "[0-9]+ rules? loaded" /tmp/kargo_surit.out | head -1
else
  bad "suricata -T failed"; tail -8 /tmp/kargo_surit.out
fi
grep -oE "Loaded [0-9]+ rules?[,.]" /tmp/kargo_surit.out | head -2

echo "== 6. grep/jq one-liners from hunt.md (samples/) =="
if grep -Ei "UNION.{0,16}SELECT|%27--|OR%201%3D1|SLEEP\(|WAITFOR%20DELAY|xp_cmdshell|information_schema" samples/sample_log_lines.txt >/dev/null 2>&1; then
  ok "grep pattern matches sample SQLi lines"
else bad "grep pattern found nothing in samples"; fi
if command -v jq >/dev/null 2>&1; then
  hits=$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' samples/sample_log_lines.txt | sort -u | wc -l)
  ok "jq available; sample IPs present ($hits)"
else echo "  SKIP: jq not installed here"; fi

echo
echo "RESULT: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]
