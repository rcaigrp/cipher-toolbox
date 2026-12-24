#!/usr/bin/env bash
# run_tests.sh — test persistence_hunt.py against dirty and clean fixture roots.
# Usage: bash run_tests.sh
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
TOOL="$HERE/.."
PY="${PYTHON:-python3}"
PASS=0; FAIL=0
ok()  { echo "PASS: $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL: $1"; FAIL=$((FAIL+1)); }

echo "== 0. --help works =="
if $PY "$TOOL/persistence_hunt.py" --help >/dev/null 2>&1; then
    ok "--help exit 0"
else
    bad "--help"
fi

echo "== 1. dirty fixture: findings present, exit 1 =="
$PY "$TOOL/persistence_hunt.py" "$HERE/fixture_dirty" >"$HERE/.dirty.out" 2>&1
rc=$?
[[ $rc -eq 1 ]] && ok "exit 1 on dirty fixture" || bad "exit $rc (expected 1); see .dirty.out"
for pat in "remote fetch-and-execute" "world-writable persistence file" \
           "udev RUN+" "apt Pre/Post-Invoke" "ld.so.preload exists" \
           "authorized_keys present but contains no keys"; do
    grep -q "$pat" "$HERE/.dirty.out" && ok "dirty: '$pat'" || bad "dirty: '$pat' not found"
done
grep -q "exec/timer unit references world-writable path" "$HERE/.dirty.out" \
    && ok "dirty: systemd ExecStart under /tmp flagged" \
    || bad "dirty: systemd /tmp ExecStart not flagged"

echo "== 2. clean fixture: no findings, exit 0 =="
$PY "$TOOL/persistence_hunt.py" "$HERE/fixture_clean" >"$HERE/.clean.out" 2>&1
rc=$?
[[ $rc -eq 0 ]] && ok "exit 0 on clean fixture" || bad "exit $rc (expected 0); see .clean.out"
grep -q "No persistence findings" "$HERE/.clean.out" && ok "clean: banner printed" || bad "clean: banner"

echo "== 3. JSON mode parses and matches =="
$PY "$TOOL/persistence_hunt.py" "$HERE/fixture_dirty" --json >"$HERE/.dirty.json" 2>&1
if $PY "$HERE/check_json.py" "$HERE/.dirty.json" fixture_dirty; then
    ok "json: parses, counts sum to findings, root matches"
else
    bad "json structure check"
fi

echo "== 4. quiet mode prints only the count =="
out=$($PY "$TOOL/persistence_hunt.py" "$HERE/fixture_dirty" -q 2>/dev/null | tail -1)
[[ "$out" =~ ^[0-9]+\ finding\(s\)$ ]] && ok "quiet: '$out'" || bad "quiet: '$out'"

echo "== 5. bad root exits 2 =="
$PY "$TOOL/persistence_hunt.py" /nonexistent/xyz >/dev/null 2>&1
[[ $? -eq 2 ]] && ok "bad root exit 2" || bad "bad root did not exit 2"

echo "== 6. unreadable files are reported once each, not twice =="
if [[ "$(id -u)" -eq 0 ]]; then
    echo "SKIP: running as root; chmod 000 fixtures are readable by root"
else
    $PY "$TOOL/persistence_hunt.py" "$HERE/fixture_unreadable" --json >"$HERE/.unreadable.json" 2>"$HERE/.unreadable.err"
    rc=$?
    [[ $rc -eq 1 ]] && ok "unreadable: exit 1 (findings still reported)" || bad "unreadable: exit $rc (expected 1)"
    if $PY "$HERE/check_json.py" "$HERE/.unreadable.json" fixture_unreadable --expect-error; then
        ok "unreadable: json ok with non-empty errors list"
    else
        bad "unreadable: json/error structure check"
    fi
    n=$(grep -c "unreadable etc/cron.d/unreadable" "$HERE/.unreadable.err" || true)
    [[ "$n" -eq 1 ]] && ok "unreadable: each unreadable file warned once (got $n)" \
        || bad "unreadable: 'unreadable etc/cron.d/unreadable' warned $n times (expected 1)"
fi

echo "== 7. real read-only run on this machine (this box) =="
$PY "$TOOL/persistence_hunt.py" / >/tmp/ph_real.out 2>&1
rc=$?
if [[ $rc -eq 0 || $rc -eq 1 ]]; then
    ok "real scan exit $rc (findings are plausible; review /tmp/ph_real.out)"
else
    bad "real scan exit $rc"
fi

rm -f "$HERE/.dirty.out" "$HERE/.clean.out" "$HERE/.dirty.json" "$HERE/.unreadable.json" "$HERE/.unreadable.err"
echo "---"
echo "RESULTS: $PASS passed, $FAIL failed"
[[ $FAIL -eq 0 ]]