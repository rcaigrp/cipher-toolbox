#!/bin/bash
# Read-only local exposure check for CVE-2026-120166
set -u
say(){ printf '%s\n' "$*"; }
say "=== CVE-2026-120166 exposure check (read-only) ==="
rc=0
# 1. installed versions (local + global)
say "--- npm packages matching cloud-sdk-js / openapi-generator ---"
found=0
for scope in "" "-g"; do
  npm ls $scope @sap/cloud-sdk-js @sap/ux-entitlements 2>/dev/null | grep -E '@sap/|cloud-sdk-js|openapi' | sed 's/^/  /' && found=1
done
# fallback: scan package-lock files
for f in $(find . -maxdepth 4 -name package-lock.json -not -path '*/node_modules/*' 2>/dev/null | head -20); do
  v=$(python3 -c "import json,sys; d=json.load(open('$f')); pkgs=d.get('packages',{}); [print('   ',k,'=>',v.get('version')) for k,v in pkgs.items() if 'cloud-sdk-js' in k or 'openapi-generator' in k]" 2>/dev/null)
  [ -n "$v" ] && say "$f" && printf '%s\n' "$v" && found=1
done
[ "$found" = 0 ] && say "  (no local installs found — nothing detected)"
# 2. package.json mentions
say "--- package.json references ---"
find . -maxdepth 4 -name package.json -not -path '*/node_modules/*' -print0 2>/dev/null | xargs -0 grep -l -iE 'cloud-sdk-js|openapi-generator' 2>/dev/null | while read -r f; do
  say "  $f:"; grep -iE 'cloud-sdk-js|openapi-generator' "$f" | sed 's/^/    /'
done
# 3. listeners
say "--- listening TCP ports (local) ---"
(command -v ss >/dev/null && ss -tln 2>/dev/null) || (command -v netstat >/dev/null && netstat -tln 2>/dev/null) || say "  (no ss/netstat)"
say "--- verdict ---"
say "Inspect results above; upgrade any cloud-sdk-js >=1.41.0 <4.9.2 to >=4.9.2."
exit 0
