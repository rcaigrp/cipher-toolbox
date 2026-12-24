#!/usr/bin/env bash
# Test check.sh against the sample apps (read-only; uses a temp dir as app root).
set -euo pipefail
cd "$(dirname "$0")/.."
chmod +x check.sh 2>/dev/null || true

echo "### 1) bundled samples (old-app = stale, new-app = ok)"
out="$(./check.sh --baseline-electron 41 --dirs samples)"
echo "$out"

pass=0; fail=0
assert() { # desc, expected-substring
  if echo "$out" | grep -qF "$2"; then
    echo "PASS: $1"; pass=$((pass+1))
  else
    echo "FAIL: $1 (expected to find: $2)"; fail=$((fail+1))
  fi
}
assert_not() { # desc, unexpected-substring
  if echo "$out" | grep -qF "$2"; then
    echo "FAIL: $1 (did not expect to find: $2)"; fail=$((fail+1))
  else
    echo "PASS: $1"; pass=$((pass+1))
  fi
}

assert "old sample app flagged stale" "old-app — electron 28.0.0 (< baseline 41)"
assert "new sample app marked ok" "new-app — electron 41.0.0"
assert "stale counter is 1" "flagged stale engines: 1"

echo
echo "### 2) --help / bad arguments (exit codes, no crash)"
if ./check.sh --help >/dev/null 2>&1; then
  echo "PASS: --help exits 0"; pass=$((pass+1))
else
  echo "FAIL: --help should exit 0"; fail=$((fail+1))
fi
if ./check.sh --help 2>&1 | grep -q "baseline-electron"; then
  echo "PASS: --help prints usage"; pass=$((pass+1))
else
  echo "FAIL: --help should print usage"; fail=$((fail+1))
fi
if ./check.sh --baseline-electron abc --dirs samples >/dev/null 2>&1; then
  echo "FAIL: non-numeric baseline should exit non-zero"; fail=$((fail+1))
else
  echo "PASS: non-numeric baseline rejected (exit $?)"; pass=$((pass+1))
fi
if ./check.sh --baseline-electron >/dev/null 2>&1; then
  echo "FAIL: missing flag value should exit non-zero"; fail=$((fail+1))
else
  echo "PASS: missing flag value rejected"; pass=$((pass+1))
fi
if ./check.sh --bogus-flag >/dev/null 2>&1; then
  echo "FAIL: unknown flag should exit non-zero"; fail=$((fail+1))
else
  echo "PASS: unknown flag rejected"; pass=$((pass+1))
fi

echo
echo "### 3) synthetic app layouts (temp root, read-only)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
# real Electron layout: resources/app/package.json (product's own version)
mkdir -p "$tmp/realapp/resources/app"
printf '{"name":"realapp","version":"3.0.0","dependencies":{"electron":"^29.4.6"}}\n' \
  > "$tmp/realapp/resources/app/package.json"
# bundled electron copy carries the engine version, app package.json says nothing
mkdir -p "$tmp/bundledapp/resources/node_modules/electron"
printf '{"name":"bundledapp","version":"1.0.0"}\n' > "$tmp/bundledapp/resources/package.json"
printf '{"name":"electron","version":"33.4.5"}\n' \
  > "$tmp/bundledapp/resources/node_modules/electron/package.json"
# app with neither dep nor binary -> "?"
mkdir -p "$tmp/nodep-app/resources"
printf '{"name":"nodep","version":"0.1.0"}\n' > "$tmp/nodep-app/resources/package.json"
# CEF library present
mkdir -p "$tmp/cefapp/usr/lib"; : > "$tmp/cefapp/usr/lib/libcef.so"

out2="$(./check.sh --baseline-electron 41 --dirs "$tmp")"
echo "$out2"
check2() { # desc, expected-substring
  if echo "$out2" | grep -qF "$2"; then
    echo "PASS: $1"; pass=$((pass+1))
  else
    echo "FAIL: $1 (expected to find: $2)"; fail=$((fail+1))
  fi
}
check2 "real Electron layout read as stale" "[STALE] realapp — electron 29.4.6"
check2 "app named by its install dir, not 'resources'" "realapp/resources/app/package.json"
check2 "bundled electron copy version used" "bundledapp — electron 33.4.5"
check2 "app with no version marked '?'" "[?]  nodep-app"
check2 "CEF library reported" "[CEF] libcef.so"
check2 "stale counter counts both" "flagged stale engines: 2"

echo
echo "### 4) binary version string (electron runtime, read with strings only)"
tmp2="$(mktemp -d)"; trap 'rm -rf "$tmp" "$tmp2"' EXIT
mkdir -p "$tmp2/vscode-like"
printf '\177ELF\002\001\001\000' > "$tmp2/vscode-like/electron"
printf 'Chrome/120.0.6099.109 Electron/27.1.3 Node/v18.18.0\0' >> "$tmp2/vscode-like/electron"
out3="$(./check.sh --baseline-electron 41 --dirs "$tmp2")"
echo "$out3"
check3() { # desc, expected-substring
  if echo "$out3" | grep -qF "$2"; then
    echo "PASS: $1"; pass=$((pass+1))
  else
    echo "FAIL: $1 (expected to find: $2)"; fail=$((fail+1))
  fi
}
check3 "electron version read out of the binary" "electron 27.1.3 embedded in binary"
check3 "binary hit flagged stale" "[STALE] vscode-like"

echo
echo "### 5) baseline is honoured (raising the floor flags more)"
out4="$(./check.sh --baseline-electron 45 --dirs "$tmp2")"
echo "$out4"
if echo "$out4" | grep -qF "flagged stale engines: 1"; then
  echo "PASS: raised baseline still flags the stale runtime"; pass=$((pass+1))
else
  echo "FAIL: raised baseline should flag the stale runtime"; fail=$((fail+1))
fi
out5="$(./check.sh --baseline-electron 1 --dirs "$tmp2")"
if echo "$out5" | grep -qF "flagged stale engines: 0"; then
  echo "PASS: baseline 1 flags nothing"; pass=$((pass+1))
else
  echo "FAIL: baseline 1 should flag nothing"; fail=$((fail+1))
fi

echo
if [[ $fail -eq 0 ]]; then
  echo "ALL TESTS PASSED ($pass)"
  exit 0
else
  echo "$fail TEST(S) FAILED ($pass passed)"
  exit 1
fi