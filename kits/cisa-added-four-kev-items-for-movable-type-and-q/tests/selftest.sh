#!/usr/bin/env bash
# selftest.sh - validate this kit's rules and scripts on THIS machine.
# Usage: bash tests/selftest.sh   (creates a local .venv, removes it at the end)
set -u
cd "$(dirname "$0")/.."
KIT="$PWD"
FAIL=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAIL=1; }

echo "== 0. venv + tools =="
if [ ! -d .venv ]; then
  uv venv .venv >/dev/null 2>&1 || python3 -m venv .venv || { fail "venv creation"; exit 1; }
fi
. .venv/bin/activate
uv pip install --quiet pyyaml yara-python pysigma pysigma-backend-splunk sigma-cli 2>/dev/null || pip install --quiet pyyaml yara-python pysigma pysigma-backend-splunk sigma-cli
SIGMA="$KIT/.venv/bin/sigma"
command -v "$SIGMA" >/dev/null 2>&1 || SIGMA="$(command -v sigma || true)"
pass "venv ready (pyyaml, yara-python, pysigma + splunk backend, sigma-cli)"

echo "== 1. Sigma YAML parses =="
python3 - <<'EOF' || fail "sigma YAML parse"
import sys, glob, yaml
files = sorted(glob.glob('rules/*.yml'))
assert files, 'no yml rules found'
for f in files:
    d = yaml.safe_load(open(f))
    assert d.get('title') and d.get('logsource') and d.get('detection'), f
print(f'  parsed {len(files)} sigma rules OK')
EOF

echo "== 2. YARA rules compile + match synthetic fixtures =="
mkdir -p tests/fixtures
cat > tests/fixtures/benign.cgi <<'EOF'
#!/usr/bin/perl
# harmless MT wizard placeholder used only to prove the rule does NOT fire
print "Content-Type: text/plain\n\nok\n";
EOF
cat > tests/fixtures/suspicious.cgi <<'EOF'
#!/usr/bin/perl
print "Content-Type: text/plain\n\n";
system("/bin/sh -c " . $ENV{Q});
# references mt-wizard.cgi handling
EOF
python3 - <<'EOF' || fail "yara compile/match"
import yara, glob, re
src = open('memrules/catdv_mt_webshell.yar').read()
names = re.findall(r'^rule\s+(\w+)', src, re.M)
r = yara.compile(filepath='memrules/catdv_mt_webshell.yar')
print(f'  compiled OK, {len(names)} rules in source: {names}')
m = r.match('tests/fixtures/suspicious.cgi')
assert any(x.rule == 'MT_Wizard_CGI_Command_Injection_Artifact' for x in m), [x.rule for x in m]
b = r.match('tests/fixtures/benign.cgi')
assert len(b) == 0, f'benign fixture matched: {[x.rule for x in b]}'
print('  suspicious fixture -> MT_Wizard_CGI_Command_Injection_Artifact; benign -> no hits')
EOF

echo "== 3. bash syntax + dry-run of both scripts =="
bash -n check_exposure.sh && pass "check_exposure.sh syntax" || fail "check_exposure.sh syntax"
bash -n mitigate.sh && pass "mitigate.sh syntax" || fail "mitigate.sh syntax"
bash check_exposure.sh >/dev/null 2>&1; rc=$?
[ $rc -eq 0 ] || [ $rc -eq 1 ] && pass "check_exposure.sh runs (exit $rc; 0=clean,1=exposure)" || fail "check_exposure.sh exit $rc"
bash mitigate.sh </dev/null >/dev/null 2>&1; rc=$?
[ $rc -eq 0 ] && pass "mitigate.sh dry-run runs (exit 0)" || fail "mitigate.sh dry-run exit $rc"
for s in check_exposure.sh mitigate.sh; do
  bash "$s" --help >/dev/null 2>&1
  [ $? -eq 0 ] && pass "$s --help exits 0" || fail "$s --help exit $?"
done

echo "== 3b. Sigma rules convert (sigma-cli, splunk target) =="
if [ -n "$SIGMA" ] && "$SIGMA" list pipelines 2>/dev/null | grep -q splunk_windows; then
  if "$SIGMA" convert -p splunk_windows -t splunk rules/*.yml >/dev/null 2>&1; then
    pass "sigma-cli converts all rules/*.yml to SPL"
  else
    for f in rules/*.yml; do
      if "$SIGMA" convert -p splunk_windows -t splunk "$f" >/dev/null 2>&1; then
        pass "sigma-cli converts $f"
      else
        fail "sigma-cli cannot convert $f"
      fi
    done
  fi
else
  info "sigma-cli/splunk backend not available in venv - skipped (run: uv pip install sigma-cli pysigma-backend-splunk)"
fi

echo "== 4. Suricata rule sanity (sid/uniqueness; full -T needs suricata binary) =="
python3 - <<'EOF' || fail "suricata rule sanity"
import re
lines = [l for l in open('rules/catdv_mt_kev.rules') if l.strip().startswith('alert ')]
sids = re.findall(r'sid:(\d+);', '\n'.join(lines))
assert len(sids) == len(set(sids)), 'duplicate sid'
assert len(lines) >= 4, f'expected >=4 rules, got {len(lines)}'
for l in lines:
    assert 'msg:' in l and 'classtype:' in l and 'sid:' in l and 'rev:' in l, l[:60]
print(f'  {len(lines)} rules, {len(set(sids))} unique sids, required keywords present')
EOF


echo "== 5. detection works on sandboxed sample data (regression) =="
if bash tests/test_detection.sh > /tmp/kitdetect.out 2>&1; then
  pass "test_detection.sh (detection + dry-run safety on sample data)"
  tail -1 /tmp/kitdetect.out | sed 's/^/  /'
else
  fail "test_detection.sh reported a problem:"
  grep -E '^FAIL' /tmp/kitdetect.out | sed 's/^/    /'
fi

echo
[ $FAIL -eq 0 ] && echo "ALL TESTS PASSED" || echo "SOME TESTS FAILED"
exit $FAIL
