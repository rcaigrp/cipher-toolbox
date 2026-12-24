#!/usr/bin/env bash
# test_detection.sh - functional test that the kit DETECTS exposure, not just
# that it runs.
#
# Regression test for a false negative found in review: check_exposure.sh set
# CATDV_FOUND=1 but never used it, so a CatDV install with no matching
# listener exited 0 ("no exposure artifacts found") and the script told the
# operator they were clean. Movable Type was flagged, CatDV was not.
#
# Method: copy both scripts into a throwaway sandbox, rewrite the hard-coded
# search roots to that sandbox, and plant harmless placeholder files in the
# shape of a real Movable Type / CatDV install. Nothing on the real
# filesystem is created, modified or removed by this test, and no network
# access happens.
#
# Usage: bash tests/test_detection.sh
set -u
KIT="$(cd "$(dirname "$0")/.." && pwd)" || exit 1
FAIL=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAIL=1; }

SANDBOX=$(mktemp -d /tmp/kitdetect.XXXXXX) || { echo "FAIL: cannot create sandbox"; exit 1; }
cleanup() { rm -rf "$SANDBOX"; }
trap cleanup EXIT

echo "== sandbox =="
echo "  sandbox: $SANDBOX (nothing outside it is touched)"

# Build a fake install: web root + CatDV dir + placeholder scripts.
mkdir -p "$SANDBOX/var/www/mt" "$SANDBOX/opt/CatDV"
printf '#!/usr/bin/perl\nprint "Content-Type: text/plain\\n\\n"\n' > "$SANDBOX/var/www/mt/mt-wizard.cgi"
printf '#!/usr/bin/perl\nprint "ok\\n"\n' > "$SANDBOX/var/www/mt/mt-data-api.cgi"
printf 'StaticFilePath %s/var/www/mt/files\n' "$SANDBOX" > "$SANDBOX/var/www/mt/mt-config.cgi"
printf 'catdv server placeholder\n' > "$SANDBOX/opt/CatDV/server.jar"

# Copy the scripts and point them at the sandbox roots.
sed -e "s#/var/www /srv/www /opt /usr/local/www /usr/share#$SANDBOX/var/www#g" \
    -e "s#/opt /srv /var /usr/local#$SANDBOX/opt#g" \
    "$KIT/check_exposure.sh" > "$SANDBOX/check_exposure.sh"
sed -e "s#/var/www /srv/www /opt /usr/local/www /usr/share#$SANDBOX/var/www#g" \
    -e "s#/opt /srv /var /usr/local#$SANDBOX/opt#g" \
    "$KIT/mitigate.sh" > "$SANDBOX/mitigate.sh"
chmod +x "$SANDBOX/check_exposure.sh" "$SANDBOX/mitigate.sh"

if ! grep -q "$SANDBOX" "$SANDBOX/check_exposure.sh"; then
  fail "could not redirect check_exposure.sh search roots to the sandbox (script layout changed)"
  exit 1
fi
pass "scripts copied and search roots redirected to the sandbox"

echo "== 1. exposure IS detected (the regression) =="
OUT=$(bash "$SANDBOX/check_exposure.sh" 2>&1); rc=$?
echo "$OUT" | grep -q 'mt-wizard.cgi exists' \
  && pass "mt-wizard.cgi flagged (CVE-2026-125615)" || fail "mt-wizard.cgi not flagged"
echo "$OUT" | grep -q 'found MT artifact' \
  && pass "Movable Type artifact reported" || fail "Movable Type artifact not reported"
echo "$OUT" | grep -q 'found CatDV artifact' \
  && pass "CatDV artifact reported" || fail "CatDV artifact not reported"
echo "$OUT" | grep -q 'CatDV artifact present on this host' \
  && pass "CatDV artifact raises VERDICT (regression: was silent)" \
  || fail "CatDV artifact did NOT raise the verdict - false negative is back"
[ $rc -eq 1 ] && pass "exit code 1 = exposure found" || fail "expected exit 1, got $rc"
echo "$OUT" | grep -q 'EXPOSURE ARTIFACTS FOUND' \
  && pass "verdict line says exposure found" || fail "verdict line wrong"
echo "$OUT" | grep -q 'Quantum CatDV found=1' \
  && pass "verdict summary reports what was found" || fail "verdict summary missing found counts"

echo "== 2. clean machine stays silent (no false alarm) =="
rm -f "$SANDBOX/var/www/mt/mt-wizard.cgi" \
      "$SANDBOX/var/www/mt/mt-data-api.cgi" \
      "$SANDBOX/var/www/mt/mt-config.cgi" \
      "$SANDBOX/opt/CatDV/server.jar"
rmdir "$SANDBOX/opt/CatDV" 2>/dev/null
OUT2=$(bash "$SANDBOX/check_exposure.sh" 2>&1); rc2=$?
[ $rc2 -eq 0 ] && pass "exit code 0 when nothing is installed" || fail "expected exit 0, got $rc2"
echo "$OUT2" | grep -q 'no Movable Type or Quantum CatDV exposure artifacts' \
  && pass "verdict line says clean" || fail "verdict line wrong on clean sandbox"

echo "== 3. --help works and exits 0 without scanning =="
for s in check_exposure.sh mitigate.sh; do
  H=$(bash "$SANDBOX/$s" --help 2>&1); hrc=$?
  [ $hrc -eq 0 ] && pass "$s --help exits 0" || fail "$s --help exit $hrc"
  echo "$H" | grep -qiE 'usage|CVE-2026' && pass "$s --help prints usage/CVEs" || fail "$s --help has no usage text"
done

echo "== 4. mitigate.sh dry-run changes nothing =="
printf '#!/usr/bin/perl\n' > "$SANDBOX/var/www/mt/mt-wizard.cgi"
BEFORE=$(find "$SANDBOX" -type f | sort; find "$SANDBOX" -type f -exec md5sum {} \; 2>/dev/null | sort)
DRY=$(bash "$SANDBOX/mitigate.sh" </dev/null 2>&1)
AFTER=$(find "$SANDBOX" -type f | sort; find "$SANDBOX" -type f -exec md5sum {} \; 2>/dev/null | sort)
[ "$BEFORE" = "$AFTER" ] && pass "dry-run left every file byte-identical" || fail "dry-run MODIFIED files"
echo "$DRY" | grep -q 'DRY-RUN' && pass "dry-run labels itself DRY-RUN" || fail "dry-run not labelled"
echo "$DRY" | grep -q '10.8.1' && pass "dry-run states the CatDV 10.8.1 fix" || fail "dry-run omits the CatDV fix"

echo "== 5. mitigate.sh --apply backs the wizard up, never deletes it =="
APPLIED=$(bash "$SANDBOX/mitigate.sh" --apply </dev/null 2>&1)
echo "$APPLIED" | grep -q 'APPLY' && pass "--apply labels itself APPLY" || fail "--apply not labelled"
# shellcheck disable=SC2086  (intentional glob across the dated backups)
if [ -f $SANDBOX/var/www/mt/mt-wizard.cgi.removed-* ]; then
  pass "mt-wizard.cgi moved to a dated backup (not deleted)"
else
  fail "mt-wizard.cgi neither moved nor left alone - backup missing"
fi

echo "== 5b. --apply prompts safely when there is no tty =="
# Put the Data API script back so the interactive prompt is actually reached.
printf '#!/usr/bin/perl\n' > "$SANDBOX/var/www/mt/mt-data-api.cgi"
NOTTY=$(bash "$SANDBOX/mitigate.sh" --apply </dev/null 2>&1)
echo "$NOTTY" | grep -q 'stdin is not a terminal' \
  && pass "Data API prompt degrades safely with no tty (no hang, no change)" \
  || fail "prompt did not degrade safely without a tty"
[ -f "$SANDBOX/var/www/mt/mt-data-api.cgi" ] \
  && pass "answering nothing leaves mt-data-api.cgi in place" \
  || fail "mt-data-api.cgi was moved without an explicit yes"

echo "== 6. unknown option is rejected =="
bash "$SANDBOX/mitigate.sh" --bogus >/dev/null 2>&1; orc=$?
[ $orc -eq 2 ] && pass "mitigate.sh rejects a bad option (exit 2)" || fail "bad option exit $orc, expected 2"

echo
if [ $FAIL -eq 0 ]; then echo "ALL DETECTION TESTS PASSED"; else echo "SOME DETECTION TESTS FAILED"; fi
exit $FAIL