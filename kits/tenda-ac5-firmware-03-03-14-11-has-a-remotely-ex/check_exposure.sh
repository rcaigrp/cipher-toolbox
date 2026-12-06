#!/usr/bin/env bash
# Read-only local exposure check for CVE-2026-144937 context.
set -u
echo "=== CVE-2026-144937 exposure check (local only, read-only) ==="

echo "
-- listening TCP ports --"
(ss -tln 2>/dev/null || netstat -tln 2>/dev/null) | head -50

echo "
-- local references to Tenda AC5 / 03.03.14.11 / ucloud --"
grep -ri -E 'tenda|03\.03\.14\.11|ucloud' /etc /opt /usr/local /home/mind --include='*' -l 2>/dev/null | head -20 || true

echo "
-- known Tenda AC5 firmware artifacts --"
ls -la /opt/tenda /opt/tenda-ac5 2>/dev/null || echo "no Tenda AC5 artifacts found locally"

echo "
-- verdict --"
if ss -tln 2>/dev/null | grep -E ':(80|443|8080|8443)\b' >/dev/null 2>&1; then
  echo "NOTE: HTTP/HTTPS-like services listening locally. Confirm they are not exposed beyond trusted networks."
else
  echo "No obviously exposed web services detected locally."
fi
echo "This machine check does not cover external devices. Inventory Tenda AC5 units off-network before relying on this."
