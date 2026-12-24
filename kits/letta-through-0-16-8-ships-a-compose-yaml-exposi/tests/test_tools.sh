#!/usr/bin/env bash
# test_tools.sh — small functional test for compose_py_helper.py and mitigate.sh
# (detection rules are covered by tests/test_rules.py).
# Uses only temp copies + the tests/samples fixtures. Never touches real files.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
KIT="$(dirname "$HERE")"
HELPER="$KIT/compose_py_helper.py"
PY=python3
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
fails=0

pass() { echo "[PASS] $1"; }
fail() { echo "[FAIL] $1"; fails=$((fails+1)); }
check() { # name, condition-already-evaluated(0/1), detail
    if [[ "$2" == 0 ]]; then pass "$1"; else fail "$1 ${3:-}"; fi
}
grepq() { grep -qE "$1" "$2"; }

echo "== compose_py_helper.py =="

# --help must exit 0 and print usage
"$PY" "$HELPER" "$TMP/x" --help >/dev/null 2>&1
check "--help exits 0" $?

# --- rotate-creds: bare values in .env (fixture) ---
cp "$HERE/samples/vulnerable.env" "$TMP/env"
"$PY" "$HELPER" "$TMP/env" rotate-creds app_u plainpass99 >/dev/null
grepq '^POSTGRES_USER=app_u$' "$TMP/env"; check "rotate: POSTGRES_USER replaced" $?
grepq '^POSTGRES_PASSWORD=plainpass99$' "$TMP/env"; check "rotate: POSTGRES_PASSWORD replaced (alnum stays unquoted)" $?
grepq 'letta' "$TMP/env" && grep -qE '^(POSTGRES_USER|POSTGRES_PASSWORD)=letta' "$TMP/env" \
    && fail "rotate: no bare letta creds left" || pass "rotate: no bare letta creds left"

# --- rotate-creds: ${VAR:-letta} fallback defaults (the regression) ---
printf 'POSTGRES_USER=${POSTGRES_USER:-letta}\nPOSTGRES_PASSWORD=${POSTGRES_PASSWORD:-letta}\nPOSTGRES_DB=letta\n' > "$TMP/envd"
"$PY" "$HELPER" "$TMP/envd" rotate-creds newuser 'S3cr3t!xY' >/dev/null
grepq '^POSTGRES_USER=newuser$' "$TMP/envd"; check "rotate: user default stripped" $?
grepq '^POSTGRES_PASSWORD="S3cr3t!xY"$' "$TMP/envd"; check "rotate: password default stripped + quoted (special chars)" $?
grepq ':-letta' "$TMP/envd" && fail "rotate: no :-letta fallback left" || pass "rotate: no :-letta fallback left"
grepq '^POSTGRES_DB=letta$' "$TMP/envd"; check "rotate: POSTGRES_DB left alone (not a credential)" $?

# --- rotate-creds: compose yaml — values + URI + YAML still valid ---
cp "$HERE/samples/vulnerable-compose.yaml" "$TMP/c"
"$PY" "$HELPER" "$TMP/c" rotate-creds app_u 'S3cr3t!xY' >/dev/null
grepq 'POSTGRES_USER: app_u' "$TMP/c"; check "rotate(compose): POSTGRES_USER replaced" $?
grepq 'POSTGRES_PASSWORD: "S3cr3t!xY"' "$TMP/c"; check "rotate(compose): password replaced + quoted" $?
grepq 'postgresql://app_u:S3cr3t!xY@letta_db:5432/letta' "$TMP/c"; check "rotate(compose): PG URI rewritten" $?
"$PY" -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$TMP/c" >/dev/null 2>&1
check "rotate(compose): result still parses as YAML" $?

# --- set-secure on vulnerable fixture: both env blocks get the key ---
cp "$HERE/samples/vulnerable-compose.yaml" "$TMP/c2"
"$PY" "$HELPER" "$TMP/c2" set-secure >/dev/null
n=$(grep -c 'LETTA_SERVER_SECURE: "true"' "$TMP/c2")
[[ "$n" == 2 ]]; check "set-secure: added to both environment blocks (got $n, want 2)" $?
"$PY" "$HELPER" "$TMP/c2" set-secure >/dev/null   # idempotence
n2=$(grep -c 'LETTA_SERVER_SECURE: "true"' "$TMP/c2")
[[ "$n2" == 2 ]]; check "set-secure: idempotent on second run (still $n2)" $?
"$PY" -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$TMP/c2" >/dev/null 2>&1
check "set-secure: result still parses as YAML" $?

# --- bind-localhost on vulnerable fixture ---
cp "$HERE/samples/vulnerable-compose.yaml" "$TMP/c3"
"$PY" "$HELPER" "$TMP/c3" bind-localhost >/dev/null
grepq '"127.0.0.1:5432:5432"' "$TMP/c3"; check "bind: \${LETTA_PG_PORT:-5432}:5432 -> 127.0.0.1:5432:5432" $?
grepq '"127.0.0.1:8283:8283"' "$TMP/c3"; check "bind: 8283:8283 -> 127.0.0.1:8283:8283" $?
"$PY" -c "import yaml,sys; yaml.safe_load(open(sys.argv[1]))" "$TMP/c3" >/dev/null 2>&1
check "bind: result still parses as YAML" $?

echo "== mitigate.sh (dry run on sandboxed copies) =="
bash -n "$KIT/mitigate.sh"; check "mitigate.sh: bash -n syntax ok" $?
"$KIT/mitigate.sh" --help >/dev/null 2>&1
check "mitigate.sh --help exits 0" $?
"$KIT/mitigate.sh" --dry-run >/dev/null 2>&1
check "mitigate.sh --dry-run exits 0" $?

echo
if [[ $fails -eq 0 ]]; then echo "ALL TOOL CHECKS PASSED"; exit 0; else echo "$fails CHECK(S) FAILED"; exit 1; fi