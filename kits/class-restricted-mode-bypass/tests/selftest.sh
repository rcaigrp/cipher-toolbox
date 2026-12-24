#!/usr/bin/env bash
# Self-test for check_restricted_mode.py — runs entirely on local fixtures.
set -u
cd "$(dirname "$0")/.."
pass=0; fail=0
chk() { # chk <desc> <expected-exit> <cmd...>
  local desc="$1" want="$2"; shift 2
  "$@" >/tmp/rmb_test.out 2>&1; got=$?
  if [ "$got" = "$want" ]; then echo "PASS: $desc (exit $got)"; pass=$((pass+1));
  else echo "FAIL: $desc (want exit $want, got $got)"; cat /tmp/rmb_test.out; fail=$((fail+1)); fi
}

# 1. bad manifest -> high finding -> exit 1
chk "bad manifest flags guard-vs-effect mismatch" 1 \
  python3 check_restricted_mode.py --manifest tests/manifest_bad.json
# 2. good manifest -> exit 0
chk "good manifest clean" 0 \
  python3 check_restricted_mode.py --manifest tests/manifest_good.json
# 2b. manifest that ADVERTISES read-only but still ships a destructive tool
chk "advertised-guard manifest flags the write tool" 0 \
  python3 check_restricted_mode.py --manifest tests/manifest_readonly_claim.json
out=$(python3 check_restricted_mode.py --manifest tests/manifest_readonly_claim.json 2>&1)
if grep -q "purge_records" <<<"$out" && ! grep -q "tool 'query'" <<<"$out"; then
  echo "PASS: advertised-guard finding names only the write tool"; pass=$((pass+1));
else echo "FAIL: advertised-guard output wrong"; echo "$out"; fail=$((fail+1)); fi
# 2c. manifest with no restriction claim at all -> medium, exit 0
chk "unguarded-tool-only manifest stays medium" 0 \
  python3 check_restricted_mode.py --manifest tests/manifest_writeonly.json
# 2d. unreadable manifest -> exit 2 (check could not run)
chk "missing manifest exits 2" 2 \
  python3 check_restricted_mode.py --manifest tests/does_not_exist.json

# 3. config scan on the fixture tree (no ~/.config pollution: use a temp HOME)
tmp=$(mktemp -d)
mkdir -p "$tmp/.config/mcp"
cat > "$tmp/.config/mcp/servers.json" <<'EOF'
{"servers": {"tsdb": {"command": "iotdb-mcp", "env": {"MODE": "read-only"}}}}
EOF
HOME="$tmp" python3 check_restricted_mode.py --scan-configs >/tmp/rmb_cfg.out 2>&1
got=$?
if [ "$got" = "0" ]; then echo "PASS: config scan exit 0 (medium finding, not high)"; pass=$((pass+1));
else echo "FAIL: config scan exit $got (want 0)"; cat /tmp/rmb_cfg.out; fail=$((fail+1)); fi
if grep -q "servers.json" /tmp/rmb_cfg.out; then
  echo "PASS: config scan names the advertised read-only file"; pass=$((pass+1));
else echo "FAIL: config scan output does not name servers.json"; cat /tmp/rmb_cfg.out; fail=$((fail+1)); fi
rm -rf "$tmp"
# 4. write-shaped tool with no claimed restriction -> medium, exit 0
chk "unguarded write tool flagged (medium, exit 0)" 0 \
  python3 check_restricted_mode.py --manifest tests/manifest_writeonly.json
if grep -q "purge_records" /tmp/rmb_test.out 2>/dev/null; then
  echo "PASS: unguarded write tool names the tool"; pass=$((pass+1));
else echo "FAIL: unguarded write finding missing tool name"; cat /tmp/rmb_test.out; fail=$((fail+1)); fi

# 5. snake_case verb must match (regression: \b never matches inside foo_bar)
chk "snake_case read-only flag + insert still high" 1 \
  python3 check_restricted_mode.py --manifest tests/manifest_bad.json
if grep -q "read_only_insert_tool" /tmp/rmb_test.out 2>/dev/null; then
  echo "PASS: snake_case guard-vs-effect match found"; pass=$((pass+1));
else echo "FAIL: snake_case match missing"; cat /tmp/rmb_test.out; fail=$((fail+1)); fi

# 6. --help works
chk "--help works" 0 python3 check_restricted_mode.py --help
echo "----"; echo "pass=$pass fail=$fail"
[ "$fail" = 0 ]
