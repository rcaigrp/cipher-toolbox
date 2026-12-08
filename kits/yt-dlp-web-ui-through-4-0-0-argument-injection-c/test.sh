#!/usr/bin/env bash
# Self-tests for the CVE-2026-147524 kit. Defensive only: no exploit code, no
# remote scanning, no changes outside a temp dir.
set -uo pipefail
cd "$(dirname "$0")"
KIT=$(pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
fail=0
pass() { printf 'PASS  %s\n' "$1"; }
bad()  { printf 'FAIL  %s\n' "$1"; fail=1; }
PY="$KIT/.venv/bin/python"
[ -x "$PY" ] || PY=python3

# 0. files present
for f in README.md hunt.md check_exposure.sh mitigate.sh \
         rules/execplaylist-injection.yml rules/yt-dlp-web-ui.yar rules/execplaylist.rules; do
  [ -f "$f" ] && pass "present: $f" || bad "missing: $f"
done

# 1. Sigma rules parse as YAML and have the required keys
if "$PY" - "$KIT/rules/execplaylist-injection.yml" <<'PY'
import sys
try:
    import yaml
except ImportError:
    print("PyYAML unavailable; skipping Sigma parse (install pyyaml in a venv)")
    sys.exit(0)
path = sys.argv[1]
docs = list(yaml.safe_load_all(open(path)))
assert docs, "no documents"
for i, d in enumerate(docs, 1):
    assert isinstance(d, dict), f"doc {i} not a mapping"
    for key in ("title", "id", "status", "logsource", "detection"):
        assert key in d, f"doc {i} missing {key}"
    assert "condition" in d["detection"], f"doc {i} detection has no condition"
print(f"OK  sigma: {len(docs)} rule(s) parsed, required fields present")
PY
then
  pass "sigma: rules/execplaylist-injection.yml"
else
  bad "sigma: rules/execplaylist-injection.yml"
fi

# 2. YARA rules compile, and match a synthetic fixture / reject a clean file
cat > "$TMP/fixture_app.txt" <<'EOF'
yt-dlp-web-ui build v4.0.0
server/playlist/playlist.go
execPlaylist handler at /api/v1/execPlaylist
argsSanitizer allowlist
EOF
printf 'hello world, nothing to see here\n' > "$TMP/clean.txt"
if yara rules/yt-dlp-web-ui.yar "$TMP/fixture_app.txt" > "$TMP/yara_hit.txt" 2>&1; then
  pass "yara: fixture matched ($(grep -c . "$TMP/yara_hit.txt") rule line(s))"
else
  bad "yara: fixture did not match or compile error:"; cat "$TMP/yara_hit.txt"
fi
# yara exits 0 with no output when nothing matches; exit 1 means "no match" too.
if yara rules/yt-dlp-web-ui.yar "$TMP/clean.txt" > "$TMP/yara_clean.txt" 2>&1 && [ ! -s "$TMP/yara_clean.txt" ]; then
  pass "yara: clean file did not match"
else
  bad "yara: clean file matched (false positive):"; cat "$TMP/yara_clean.txt"
fi

# 3. Suricata rules: structural check with the kit linter (no suricata installed here)
LINTER="$KIT/../../toolbox/rule-linter/rule_linter.py"
if [ -f "$LINTER" ]; then
  if "$PY" "$LINTER" rules >/dev/null 2>&1; then
    pass "suricata+yara: folder lint via toolbox/rule-linter"
  else
    "$PY" "$LINTER" rules || true
    bad "rule-linter reported errors (see output above)"
  fi
else
  bad "toolbox/rule-linter not found"
fi
# and a basic sanity check of our own: every rule line has msg, sid, rev and balanced parens
if awk '
  /^alert/ {
    n++;
    if ($0 !~ /msg:/) { print "  rule " n " missing msg:"; err=1 }
    if ($0 !~ /sid:/) { print "  rule " n " missing sid:"; err=1 }
    if ($0 !~ /rev:/) { print "  rule " n " missing rev:"; err=1 }
    o=gsub(/\(/,"("); c=gsub(/\)/,")");
    if (o != c) { print "  rule " n " unbalanced parens"; err=1 }
  }
  END { if (err) exit 1; print "  " n " alert rule(s) checked (msg/sid/rev/parens)" }
' rules/execplaylist.rules; then
  pass "suricata: rule structure"
else
  bad "suricata: rule structure"
fi
# unique SIDs
sids=$(grep -o 'sid:[0-9]*' rules/execplaylist.rules | sort | uniq -d)
[ -z "$sids" ] && pass "suricata: SIDs unique" || bad "suricata: duplicate SIDs: $sids"

# 4. shellcheck both scripts
if command -v shellcheck >/dev/null 2>&1; then
  if shellcheck check_exposure.sh mitigate.sh; then
    pass "shellcheck: both scripts clean"
  else
    bad "shellcheck: findings above"
  fi
else
  bad "shellcheck not installed"
fi

# 5. bash syntax
bash -n check_exposure.sh && pass "bash -n check_exposure.sh" || bad "bash -n check_exposure.sh"
bash -n mitigate.sh && pass "bash -n mitigate.sh" || bad "bash -n mitigate.sh"

# 6. check_exposure.sh runs read-only and prints a verdict
out=$(bash check_exposure.sh 2>&1); rc=$?
if [ $rc -le 2 ] && printf '%s' "$out" | grep -q 'VERDICT'; then
  pass "check_exposure.sh ran (exit $rc, verdict printed)"
else
  bad "check_exposure.sh (exit $rc, no verdict)"; printf '%s\n' "$out" | tail -20
fi

# 6b. the endpoint probe must use POST: the affected endpoint is POST-only, so a
#     GET-only probe would report a vulnerable service as "did not answer".
if grep -q -- "-X POST" check_exposure.sh; then
  pass "check_exposure.sh probes the endpoint with POST"
else
  bad "check_exposure.sh endpoint probe is not POST (would miss a POST-only service)"
fi
# and the probe body must stay empty/harmless: no injected option strings
if grep -E -- "-d .*--(exec|print|paths|output|postprocessor-args|import)" check_exposure.sh >/dev/null; then
  bad "check_exposure.sh probe body contains an injected option (must stay empty)"
else
  pass "check_exposure.sh probe body carries no injected options"
fi

# 7. mitigate.sh is dry-run by default and changes nothing
out=$(bash mitigate.sh 2>&1); rc=$?
if [ $rc -eq 0 ] && printf '%s' "$out" | grep -q 'DRY-RUN'; then
  pass "mitigate.sh dry-run (exit 0, DRY-RUN printed)"
else
  bad "mitigate.sh dry-run (exit $rc)"; printf '%s\n' "$out" | tail -20
fi
if printf '%s' "$out" | grep -qE '\[APPLY\] running:'; then
  bad "mitigate.sh dry-run printed an APPLY action"
else
  pass "mitigate.sh dry-run executed nothing"
fi
# --apply path: only step 1 (stop a service that does not exist here) runs; verify it exits 0
out=$(bash mitigate.sh --apply 2>&1); rc=$?
if [ $rc -eq 0 ]; then
  pass "mitigate.sh --apply ran (exit 0)"
else
  bad "mitigate.sh --apply (exit $rc)"; printf '%s\n' "$out" | tail -20
fi
# --help
bash mitigate.sh --help >/dev/null 2>&1 && pass "mitigate.sh --help" || bad "mitigate.sh --help"
# bad option -> exit 2
bash mitigate.sh --bogus >/dev/null 2>&1 && bad "mitigate.sh accepted a bad option" || pass "mitigate.sh rejects bad option (exit 2)"

echo
if [ $fail -eq 0 ]; then echo "TESTS PASS"; else echo "TESTS FAIL"; fi
exit $fail
