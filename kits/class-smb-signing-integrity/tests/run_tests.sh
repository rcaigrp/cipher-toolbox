#!/bin/sh
# Tests for the class-smb-signing-integrity kit. Read-only: every check runs on THIS
# machine only; nothing connects to port 445 anywhere and no file is modified.
#
#   sh tests/run_tests.sh
#
# Exit 0 = all tests passed, 1 = at least one failed.
set -u

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
cd "$root" || exit 2

pass=0
fail=0

# expect_exit <wanted exit code> <test name> <command...>
expect_exit() {
    want=$1; name=$2; shift 2
    out=$("$@" 2>&1); got=$?
    if [ "$got" = "$want" ]; then
        pass=$((pass + 1)); printf 'ok   %-52s (exit %s)\n' "$name" "$got"
    else
        fail=$((fail + 1)); printf 'FAIL %-52s (exit %s, wanted %s)\n' "$name" "$got" "$want"
        printf '%s\n' "$out" | sed 's/^/       | /'
    fi
}

# expect_out <exit> <name> <regexp the output must match> <command...>
expect_out() {
    want=$1; name=$2; re=$3; shift 3
    out=$("$@" 2>&1); got=$?
    if [ "$got" = "$want" ] && printf '%s' "$out" | grep -qE "$re"; then
        pass=$((pass + 1)); printf 'ok   %-52s (exit %s)\n' "$name" "$got"
    else
        fail=$((fail + 1))
        printf 'FAIL %-52s (exit %s wanted %s; match=%s)\n' "$name" "$got" "$want" \
            "$(printf '%s' "$out" | grep -qE "$re" && echo yes || echo no)"
        printf '%s' "$out" | sed 's/^/       | /'
    fi
}

echo "== check_exposure.py =="
expect_out  0 "--help exits 0"                 '^Usage: check_exposure.py' python3 check_exposure.py --help
expect_exit 2 "--unknown-arg is a usage error" python3 check_exposure.py --nope
expect_out  1 "--conf flags optional signing"  "server signing is 'auto'"  \
            python3 check_exposure.py --conf tests/fakeetc/smb.conf
expect_out  1 "--conf flags min protocol nt1"  "server min protocol = nt1" \
            python3 check_exposure.py --conf tests/fakeetc/smb.conf
expect_out  0 "--conf on hardened config is clean" '\[ok\] No findings' \
            python3 check_exposure.py --conf tests/fakeetc/smb_hardened.conf
expect_out  1 "old Samba on PATH is flagged"   'Samba version 4\.17\.5 is below the patched' \
            env PATH="$root/tests/fakebin_old:$PATH" python3 check_exposure.py
expect_out  0 "patched Samba on PATH is clean" '\[ok\] No findings' \
            env PATH="$root/tests/fakebin:$PATH" python3 check_exposure.py
expect_out  0 "clean host run is clean"        '\[ok\] No findings' \
            python3 check_exposure.py

echo
echo "== detections/class-smb-signing.rules =="
if command -v suricata >/dev/null 2>&1; then
    logdir=$(mktemp -d)
    suricata -T -c /etc/suricata/suricata.yaml -S detections/class-smb-signing.rules \
        -l "$logdir" >"$logdir/out" 2>&1; rc=$?
    if [ "$rc" = 0 ] && grep -q "successfully loaded" "$logdir/out"; then
        pass=$((pass + 1)); printf 'ok   %-52s (exit %s)\n' "suricata -T loads the rules" 0
    else
        fail=$((fail + 1)); printf 'FAIL %-52s (exit %s)\n' "suricata -T loads the rules" "$rc"
        sed 's/^/       | /' "$logdir/out"
    fi
    rm -rf "$logdir"
else
    echo "skip suricata -T (suricata not installed here)"
fi

echo
echo "== detections/class-smb-signing.yml =="
python3 - <<'PY'
import sys, yaml
docs = list(yaml.safe_load_all(open("detections/class-smb-signing.yml")))
bad = [d for d in docs if not (d.get("title") and d.get("id"))]
print(("ok   " if docs and not bad else "FAIL ") + f"Sigma YAML parses ({len(docs)} docs)")
sys.exit(0 if docs and not bad else 1)
PY
[ $? = 0 ] && pass=$((pass + 1)) || fail=$((fail + 1))

echo
echo "passed: $pass  failed: $fail"
[ "$fail" = 0 ] || exit 1