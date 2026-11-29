#!/usr/bin/env bash
set -u
echo "== CVE-2026-138201 DIR-629 exposure check (read-only) =="
findings=0
echo "-- listening web/NTP-like services (local)"
for pat in ':80\b' ':443\b' ':123\b'; do
  hits=$(ss -tln 2>/dev/null | grep -E "$pat" || true)
  if [ -n "$hits" ]; then
    echo "$hits"
    findings=$((findings+1))
  fi
done
[ "$findings" -eq 0 ] && echo "(none found)"
echo "-- DEVICE.TIME.php references (local FS)"
grep -ri "DEVICE.TIME.php" /etc /var/www /opt /usr/local 2>/dev/null | head -20 || echo "(none found)"
echo "-- DIR-629-like config/firmware markers"
grep -riE "\b(dir-?629|d-?link)\b" /etc /opt /usr/local 2>/dev/null | head -10 || echo "(none found)"
echo "== Verdict: review above; exposure of DIR-629 not detectable on this host unless it is one. =="
