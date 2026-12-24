#!/usr/bin/env bash
# Run every test in this kit. Usage: tests/test_kit.sh
# Requires: python3, sudo (for the Suricata live test only).
set -u
KIT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$KIT"
FAIL=0

# bootstrap the rule-test venv if it is absent (it is not kept in git)
if [ ! -x .venv/bin/python ]; then
  echo "== 0. bootstrapping .venv (yara-python, pyyaml) =="
  uv venv .venv -q && uv pip install -q --python .venv/bin/python -r requirements.txt || { echo "[FAIL] venv bootstrap"; exit 1; }
fi

run() {
  echo "============================================================"
  echo "TEST: $1"; shift
  if "$@"; then echo "--> PASS: $1"; else echo "--> FAIL: $1"; FAIL=1; fi
}

echo "== 1. shell syntax =="
bash -n check_exposure.sh && bash -n mitigate.sh && echo "syntax ok"

echo; echo "== 2. YARA rule compile + sample matching =="
.venv/bin/python tests/test_yara.py || FAIL=1

echo; echo "== 3. Sigma rule YAML validity =="
.venv/bin/python tests/test_sigma.py || FAIL=1

echo; echo "== 4. check_exposure.sh dry-run (read-only) =="
OUT=$(LITELLM_CONFIG_EXTRA="$KIT/tests/samples" ./check_exposure.sh) || { echo "$OUT"; FAIL=1; }
echo "$OUT" | grep -q "REINTRODUCES GHSA-6g5v-v6mm-qqfv" && echo "  [ok] flags bad config (parse_request_body_like_route: false)" || { echo "  [FAIL] bad config not flagged"; FAIL=1; }
echo "$OUT" | grep -q "auth_type: oauth2" && echo "  [ok] flags MCP oauth2 servers" || { echo "  [FAIL] oauth2 not flagged"; FAIL=1; }
echo "$OUT" | grep -q "VERDICT:" && echo "  [ok] prints verdict" || FAIL=1

echo; echo "== 5. mitigate.sh default dry-run (no changes) =="
BEFORE=$(md5sum tests/samples/litellm_config_bad.yaml)
OUT=$(LITELLM_CONFIG_EXTRA="$KIT/tests/samples" ./mitigate.sh) || { echo "$OUT"; FAIL=1; }
echo "$OUT" | grep -q "DRY-RUN" && echo "  [ok] header says DRY-RUN" || { echo "  [FAIL] no DRY-RUN banner"; FAIL=1; }
echo "$OUT" | grep -q "\[WOULD\]" && echo "  [ok] shows [WOULD] changes" || { echo "  [FAIL] no [WOULD] lines"; FAIL=1; }
echo "$OUT" | grep -q "\[DONE\]" && { echo "  [FAIL] --apply happened in dry-run!"; FAIL=1; } || echo "  [ok] no [DONE] changes in dry-run"
AFTER=$(md5sum tests/samples/litellm_config_bad.yaml)
[ "$BEFORE" = "$AFTER" ] && echo "  [ok] samples untouched" || { echo "  [FAIL] sample changed!"; FAIL=1; }

echo; echo "== 6. mitigate.sh --apply on a COPY (backup created) =="
TMP=$(mktemp /tmp/litellm_mitigate_XXXX.yaml); cp tests/samples/litellm_config_bad.yaml "$TMP"
./mitigate.sh --apply "$TMP" >/dev/null || { echo "  [FAIL] --apply errored"; FAIL=1; }
grep -q "parse_request_body_like_route" "$TMP" && { echo "  [FAIL] dangerous line still present"; FAIL=1; } || echo "  [ok] dangerous line removed"
ls "$TMP".bak-* >/dev/null 2>&1 && echo "  [ok] backup created" || { echo "  [FAIL] no backup"; FAIL=1; }
rm -f "$TMP" "$TMP".bak-*

echo; echo "== 7. Suricata: config test + live loopback detection =="
if [ "$(id -u)" -ne 0 ]; then run "suricata live" sudo bash tests/test_suricata_live.sh "$KIT"; else run "suricata live" bash tests/test_suricata_live.sh "$KIT"; fi

echo; echo "============================================================"
if [ "$FAIL" -eq 0 ]; then echo "ALL TESTS PASS"; else echo "SOME TESTS FAILED"; fi
exit $FAIL