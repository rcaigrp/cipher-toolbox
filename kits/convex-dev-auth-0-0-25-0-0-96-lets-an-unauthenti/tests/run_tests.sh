#!/usr/bin/env bash
# run_tests.sh - validate every detection rule and script in this kit.
# Defensive only; runs entirely on this machine, no network.
set -u
cd "$(dirname "$0")/.."
PY=./.venv/bin/python
[ -x "$PY" ] || PY=python3
RC=0
fail() { echo "FAIL: $*"; RC=1; }
ok()   { echo "OK:   $*"; }

echo "== Sigma rules (YAML parse + required fields) =="
$PY tests/check_sigma.py detection/rules/sigma/*.yml || RC=1

echo
echo "== YARA rules (compile + match synthetic sample) =="
$PY tests/check_yara.py detection/rules/yara/*.yar || RC=1
$PY - <<'EOF' || RC=1
import sys, yara
rules = yara.compile(filepath="detection/rules/yara/convex_auth_otp_takeover.yar")
with open("tests/samples/log_sample.txt", "rb") as f:
    data = f.read()
matches = rules.match(data=data)
names = {m.rule for m in matches}
assert "ConvexAuth_OTP_Takeover_Artifacts" in names, f"expected OTP_Takeover rule to match, got {names}"
print("OK:   yara rules match synthetic log sample:", sorted(names))
EOF

echo
echo "== Suricata/Snort rules (syntax lint) =="
$PY tests/check_suricata.py detection/rules/suricata/*.rules || RC=1

echo
echo "== check_exposure.py (dry-run, read-only) =="
$PY check_exposure.py --path tests/samples/vulnerable-project > /tmp/expo_vuln.out; v=$?
[ $v -eq 1 ] && ok "vulnerable fixture -> exit 1 (action required)" || fail "vulnerable fixture exit=$v expected 1"
grep -q "0.0.96" /tmp/expo_vuln.out && ok "flags 0.0.96" || fail "did not flag 0.0.96"
grep -qi "generateVerificationToken" /tmp/expo_vuln.out && ok "flags short code literal" || fail "missed short code literal"
$PY check_exposure.py --path tests/samples/clean-project > /tmp/expo_clean.out; c=$?
grep -q "VERDICT" /tmp/expo_clean.out && ok "clean fixture prints verdict" || fail "clean fixture no verdict"
grep -qi "CRITICAL" /tmp/expo_clean.out && fail "clean fixture unexpectedly critical" || ok "clean fixture not critical"
$PY check_exposure.py --path /nonexistent-xyz >/dev/null 2>&1; e=$?
[ $e -eq 2 ] && ok "bad path -> exit 2" || fail "bad path exit=$e expected 2"

echo
echo "== lockfile scanners (pnpm v6/v9 + yarn.lock regression) =="
$PY tests/check_lockfiles.py || RC=1
$PY check_exposure.py --path tests/samples/lockfile-project > /tmp/expo_lock.out 2>&1; l=$?
[ $l -eq 1 ] && ok "lockfile fixture -> exit 1 (action required)" || fail "lockfile fixture exit=$l expected 1"
grep -q "pnpm-lock.yaml" /tmp/expo_lock.out && ok "reports pnpm-lock.yaml source" || fail "did not report pnpm-lock.yaml"
grep -q "yarn.lock" /tmp/expo_lock.out && ok "reports yarn.lock source" || fail "did not report yarn.lock"
echo
echo "== mitigate.py (dry-run default, --apply writes only notes) =="
tmp=$(mktemp -d)
cp -r tests/samples/vulnerable-project/. "$tmp"/
before=$(find "$tmp" -type f | sort | md5sum)
$PY mitigate.py --path "$tmp" > /tmp/mit_dry.out; d=$?
[ $d -eq 0 ] && ok "dry-run exit 0" || fail "dry-run exit=$d"
grep -q "DRY-RUN" /tmp/mit_dry.out && ok "dry-run labelled" || fail "not labelled dry-run"
after=$(find "$tmp" -type f | sort | md5sum)
[ "$before" = "$after" ] && ok "dry-run modified nothing" || fail "dry-run changed files!"
$PY mitigate.py --path "$tmp" --apply > /tmp/mit_apply.out; a=$?
[ $a -eq 0 ] && ok "apply exit 0" || fail "apply exit=$a"
[ -f "$tmp/MITIGATION_NOTES.md" ] && ok "apply wrote MITIGATION_NOTES.md" || fail "apply wrote nothing"
# only the new notes file may differ; app code must be byte-identical:
if diff -r tests/samples/vulnerable-project "$tmp" | grep -q "^diff.*vulnerable-project"; then
  fail "apply touched app files"
else
  ok "apply left app files untouched"
fi
rm -rf "$tmp"

echo
if [ $RC -eq 0 ]; then echo "ALL TESTS PASSED"; else echo "TESTS FAILED"; fi
exit $RC
