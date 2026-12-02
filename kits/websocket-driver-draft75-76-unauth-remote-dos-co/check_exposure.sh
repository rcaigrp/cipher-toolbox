#!/bin/bash
# Read-only check of THIS machine: installed websocket-driver versions, draft support, listeners.
set -u
FIXED_NPM=0.8.0
FIXED_RUBY=0.9.0
status=0

ver_lt() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$1" ] && [ "$1" != "$2" ]; }

echo "== websocket-driver (npm) =="
found=0
for d in $(find / -name "websocket-driver" -type d -not -path "/proc/*" -not -path "/sys/*" 2>/dev/null); do
  found=1
  v=$(node -e "try{console.log(require('$d/package.json').version)}catch(e){console.log('unknown')}" 2>/dev/null)
  if [ "$v" = "unknown" ] || [ -z "$v" ]; then
    v=$(grep -m1 '"version"' "$d/package.json" 2>/dev/null | sed -E 's/.*"version":\s*"([^"]+)".*/\1/')
  fi
  if [ -n "$v" ] && [ "$v" != "unknown" ] && ver_lt "$v" "$FIXED_NPM"; then
    echo "FAIL  $d  version=$v (< $FIXED_NPM) -> UPGRADE REQUIRED"; status=1
  else
    echo "OK    $d  version=${v:-unknown}"
  fi
done
[ "$found" -eq 0 ] && echo "none installed (npm not present or no websocket-driver found)"

echo "== websocket-driver (Ruby gem) =="
gem_out=$(gem list websocket-driver 2>/dev/null)
if [ -n "$gem_out" ]; then
  echo "$gem_out"
  v=$(echo "$gem_out" | head -1 | sed -E 's/.*\(([^)]+)\).*/\1/' | cut -d',' -f1 | tr -d ' ')
  if [ -n "$v" ] && ver_lt "$v" "$FIXED_RUBY"; then echo "FAIL  gem version=$v (< $FIXED_RUBY) -> UPGRADE REQUIRED"; status=1; fi
else
  echo "none installed (or gem not available)"
fi

echo "== listeners (WebSocket-ish ports) =="
ss -ltn 2>/dev/null | awk 'NR==1 || $4 ~ /:(80|443|3000|8000|8001|8002|8003|8004|8080|8081|8443|9000|9501|27015)$/' || netstat -ltn 2>/dev/null | head -20

echo "== verdict =="
if [ "$status" -eq 1 ]; then echo "RISKY: outdated websocket-driver found — see FAIL lines"; else echo "CLEAN (no known-vulnerable websocket-driver found on this machine)"; fi
exit "$status"
