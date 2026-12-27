#!/usr/bin/env bash
# Test harness for the CVE-2026-160415 kit. Runs everything that can be
# checked on this computer, without touching anything outside a temp dir.
set -u
KIT="$(cd "$(dirname "$0")" && pwd)"
cd "$KIT"
FAIL=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAIL=1; }

echo "=== [1] Shell script syntax (bash -n) ==="
for f in check_exposure.sh mitigate.sh test.sh; do
    if bash -n "$f" 2>/dev/null; then pass "bash -n $f"; else fail "bash -n $f"; fi
done

echo
echo "=== [2] Sigma rules parse + required keys ==="
python3 - <<'EOF'
import sys, yaml
from pathlib import Path
ok = True
for p in sorted(Path("detection").glob("*.yml")):
    try:
        docs = list(yaml.safe_load_all(p.read_text()))
        assert len(docs) == 1 and isinstance(docs[0], dict), "not a single mapping"
        d = docs[0]
        for key in ("title", "logsource", "detection", "level"):
            assert key in d, f"missing {key}"
        print(f"PASS: sigma {p.name} parses, has title/logsource/detection/level")
    except Exception as e:
        print(f"FAIL: sigma {p.name}: {e}")
        ok = False
sys.exit(0 if ok else 1)
EOF
[ $? -eq 0 ] || FAIL=1

echo
echo "=== [3] YARA rules compile and match fixtures (yara-python in kit venv) ==="
if [ ! -d .venv ]; then
    uv venv .venv >/dev/null 2>&1
fi
if ! .venv/bin/python -c "import yara" >/dev/null 2>&1; then
    uv pip install --python .venv/bin/python yara-python pyyaml >/dev/null 2>&1
fi
.venv/bin/python - <<'EOF'
import sys, tempfile, os
try:
    import yara
except ImportError:
    print("NOTE: yara-python not installed in .venv; skipping (install: uv pip install yara-python)")
    sys.exit(0)

tmp = tempfile.mkdtemp(prefix="kit_test_")
try:
    # Synthetic VULNERABLE backend file: unauth callMethod dispatch +
    # execSync with interpolation + sudo. Mirrors the PRE-fix pattern only.
    vuln = os.path.join(tmp, "vulnerable_backend.js")
    with open(vuln, "w") as f:
        f.write("""
// synthetic pre-fix pattern for detection testing (no real code)
io.of('/volumio').on('connection', function(socket){
  socket.on('callMethod', function(data){
    var thisPlugin = plugins[data.plugin];
    thisPlugin[data.method](data);
  });
});
function setTimezone(tz){ execSync(`sudo timedatectl set-timezone ${tz}`); }
function setHostname(h){ execSync('sudo hostnamectl set-hostname ' + h); }
function sendCrashReport(d){ execSync(`sudo curl -d @report https://errors.example/${d.id}`); }
""")
    # Synthetic FIXED backend file: execFileSync, no shell interpolation.
    fixed = os.path.join(tmp, "fixed_backend.js")
    with open(fixed, "w") as f:
        f.write("""
// synthetic post-fix pattern (execFileSync + validation + auth)
io.of('/volumio').on('connection', function(socket){
  socket.on('callMethod', function(data){
    if (!socket.request.session || !socket.request.session.auth) return;
    var thisPlugin = plugins[data.plugin];
    if (!/^[a-zA-Z0-9_]+$/.test(data.method)) return;
    thisPlugin[data.method](data);
  });
});
function setTimezone(tz){
  if(!/^[A-Za-z0-9_+\\/-]+$/.test(tz)) throw new Error('bad tz');
  execFileSync('timedatectl', ['set-timezone', tz]);
}
function setHostname(h){
  if(!/^[a-zA-Z0-9-]+$/.test(h)) throw new Error('bad host');
  execFileSync('hostnamectl', ['set-hostname', h]);
}
""")
    ns = yara.compile(filepath="detection/volumio_callmethod.yar")
    r_vuln = ns.match(vuln)
    r_fixed = ns.match(fixed)
    names_v = {m.rule for m in r_vuln}
    names_f = {m.rule for m in r_fixed}
    ok = True
    if "volumio_backend_callmethod_noauth_dispatch" in names_v:
        print("PASS: vulnerable fixture matched callmethod_noauth_dispatch")
    else:
        print(f"FAIL: vulnerable fixture not matched (got {names_v})"); ok = False
    if "volumio_backend_execsync_client_data_class" in names_v:
        print("PASS: vulnerable fixture matched execsync_client_data_class")
    else:
        print(f"FAIL: execsync class rule missed vulnerable fixture (got {names_v})"); ok = False
    if "volumio_backend_callmethod_noauth_dispatch" in names_f:
        print("FAIL: fixed fixture should NOT match the vulnerable dispatch rule"); ok = False
    else:
        print("PASS: fixed fixture does not match vulnerable dispatch rule")
    if "volumio_backend_fixed_marker_execfile" in names_f:
        print("PASS: fixed fixture matched fixed_marker_execfile")
    else:
        print("NOTE: fixed fixture did not match fixed_marker_execfile (marker is informational)")
    sys.exit(0 if ok else 1)
finally:
    import shutil; shutil.rmtree(tmp, ignore_errors=True)
EOF
[ $? -eq 0 ] || FAIL=1

echo
echo "=== [4] Suricata rules syntax check (suricata -T) ==="
TMPD="$(mktemp -d)"
mkdir -p "$TMPD/rules" "$TMPD/logs"
cp detection/volumio_callmethod.rules "$TMPD/rules/"
cat > "$TMPD/suricata.yaml" <<YAML
%YAML 1.1
---
default-log-dir: $TMPD/logs
vars:
  address-groups:
    HOME_NET: "[192.168.0.0/16]"
    EXTERNAL_NET: "!\$HOME_NET"
    VOLUMIO_NET: "[192.168.83.0/24]"
outputs:
  - eve-log:
      enabled: no
default-rule-path: $TMPD/rules
rule-files:
  - volumio_callmethod.rules
YAML
if suricata -T -c "$TMPD/suricata.yaml" -S "$TMPD/rules/volumio_callmethod.rules" >/dev/null 2>&1; then
    pass "suricata -T accepted detection/volumio_callmethod.rules"
else
    fail "suricata -T rejected the rules; output:"
    suricata -T -c "$TMPD/suricata.yaml" -S "$TMPD/rules/volumio_callmethod.rules" 2>&1 | tail -20
fi
rm -rf "$TMPD"

echo
echo "=== [5] check_exposure.sh runs on this machine (read-only) ==="
OUT="$(bash check_exposure.sh)"; RC=$?
echo "$OUT" | tail -8
if [ "$RC" -eq 0 ] || [ "$RC" -eq 1 ] || [ "$RC" -eq 2 ]; then
    pass "check_exposure.sh exited with valid verdict code ($RC)"
else
    fail "check_exposure.sh exit code $RC unexpected"
fi

echo
echo "=== [6] mitigate.sh dry-run changes nothing ==="
BEFORE="$(ss -tln 2>/dev/null | md5sum; iptables -S 2>/dev/null | md5sum)"
OUT="$(bash mitigate.sh)"; RC=$?
AFTER="$(ss -tln 2>/dev/null | md5sum; iptables -S 2>/dev/null | md5sum)"
echo "$OUT" | grep -c 'DRY-RUN' | xargs -I{} echo "  dry-run lines printed: {}"
if [ "$RC" -eq 0 ] && [ "$BEFORE" = "$AFTER" ]; then
    pass "mitigate.sh dry-run exited 0 and changed nothing"
else
    fail "mitigate.sh dry-run rc=$RC or state changed"
fi
if echo "$OUT" | grep -q '\[DRY-RUN\]'; then
    pass "mitigate.sh prints DRY-RUN markers by default"
else
    fail "mitigate.sh missing DRY-RUN markers"
fi

echo
echo "=== [7] Usage guard: mitigate.sh with bad arg ==="
bash mitigate.sh --bogus >/dev/null 2>&1
if [ $? -eq 2 ]; then pass "mitigate.sh rejects unknown flag with exit 2"; else fail "mitigate.sh flag handling"; fi

echo
echo "=== [8] check_exposure.sh verdict logic via version override ==="
OUT="$(VOLUMIO_VERSION_OVERRIDE="4.200" bash check_exposure.sh 2>/dev/null)"; RC=$?
if [ "$RC" -eq 2 ] && echo "$OUT" | grep -q "AFFECTED"; then
    pass "version 4.200 -> verdict AFFECTED, exit 2"
else
    fail "version 4.200 gave rc=$RC / verdict:"; echo "$OUT" | tail -5; FAIL=1
fi
OUT="$(VOLUMIO_VERSION_OVERRIDE="4.264" bash check_exposure.sh 2>/dev/null)"; RC=$?
if [ "$RC" -eq 0 ] && echo "$OUT" | grep -q "PATCHED"; then
    pass "version 4.264 -> verdict PATCHED, exit 0"
else
    fail "version 4.264 gave rc=$RC / verdict:"; echo "$OUT" | tail -5; FAIL=1
fi
OUT="$(VOLUMIO_VERSION_OVERRIDE="3.999" bash check_exposure.sh 2>/dev/null)"; RC=$?
if [ "$RC" -eq 2 ] && echo "$OUT" | grep -q "AFFECTED"; then
    pass "version 3.999 -> verdict AFFECTED, exit 2"
else
    fail "version 3.999 gave rc=$RC"; FAIL=1
fi

echo
if [ "$FAIL" -eq 0 ]; then
    echo "ALL TESTS PASSED"
else
    echo "SOME TESTS FAILED"
fi
exit "$FAIL"
