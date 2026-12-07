#!/bin/bash
# Read-only exposure check for THIS machine only.
set -u
echo "== HashiCorp CI breach kit: local exposure check =="
fail=0

echo "--- terraform/tofu/vault binaries ---"
for b in terraform tofu vault; do
  if command -v "$b" >/dev/null 2>&1; then
    echo "FOUND $b: $($b version 2>/dev/null | head -1)"
  else
    echo "not found: $b"
  fi
done

echo "--- lock files in cwd ---"
locks=$(find . -maxdepth 4 -name ".terraform.lock.hcl" -o -maxdepth 4 -name "terraform.lock.hcl" 2>/dev/null | head -20)
if [ -n "$locks" ]; then echo "$locks"; else echo "no lock files found in cwd (warn if terraform is used here)"; fail=$((fail+1)); fi

echo "--- automation accounts in sudoers/cron/systemd (read-only) ---"
grep -R -i -E "terraform|hcl|vault" /etc/cron* /etc/systemd/system 2>/dev/null | head -10 || true

echo "--- listening services (read-only) ---"
(ss -lnt 2>/dev/null || netstat -lnt 2>/dev/null) | head -20 || echo "ss/netstat unavailable"

echo "--- env var exposure scan (names only, no values) ---"
env | cut -d= -f1 | grep -i -E "secret|token|key|password|credential" | head -20 || echo "no obvious secret-looking env names"

echo "== result: $( [ "$fail" -gt 0 ] && echo "REVIEW NEEDED ($fail warn)" || echo "OK-ish, manual review still required" ) =="
