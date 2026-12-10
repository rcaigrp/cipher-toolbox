#!/usr/bin/env bash
# check_exposure.sh — READ-ONLY exposure check for C-COM iNetVu 7715 ACU risk.
# Checks THIS machine only. Never contacts any other host, never scans.
# CVE context: CVE-2026-148947/148948/149026/148949 (firmware < 9.11.1.1).
# Exit code: 0 = no findings, 1 = findings, 2 = error.
set -u
FINDINGS=0
hr(){ printf '%.0s-' {1..72}; echo; }
ok(){   echo "  [ OK ] $*"; }
warn(){ echo "  [WARN] $*"; FINDINGS=$((FINDINGS+1)); }
info(){ echo "  [info] $*"; }

hr; echo "iNetVu 7715 exposure check — $(hostname) — $(date -u +%FT%TZ)"
echo "NOTE: read-only; checks this host only; no network contact with other machines."
hr

echo
echo "== 1. Local services that could be an ACU or its proxy =="
# An ACU is an embedded device; this host would only be exposed as (a) a
# management workstation with routes/firewall holes, (b) running a proxy/VM
# bridging to the ACU net, or (c) itself misconfigured with port 80 open.
LISTENERS=$(ss -tulnpH 2>/dev/null || ss -tulpnH 2>/dev/null)
if [ -z "$LISTENERS" ]; then
  info "no TCP/UDP listeners found (or ss unavailable)"
else
  echo "$LISTENERS" | while read -r line; do
    # flag any listener on web/management ports bound beyond loopback
    if echo "$line" | grep -qE '(:80|:443|:8080|:8443)\b'; then
      if echo "$line" | grep -qE '(0\.0\.0\.0|\*|:::|\[::\]):'; then
        echo "  [WARN] web/management port open on all interfaces: $line"
      else
        echo "  [ OK ] web/management port loopback-only: $line"
      fi
    fi
  done
  WEB_ALL=$(echo "$LISTENERS" | grep -E '(:80|:443|:8080|:8443)\b' | grep -cE '(0\.0\.0\.0|\*|:::|\[::\]):' || true)
  if [ "${WEB_ALL:-0}" -gt 0 ]; then
    warn "web/management ports (80/443/8080/8443) are reachable from other hosts — if this box manages or can reach an ACU, verify firewall policy"
  else
    ok "no web/management port bound to external interfaces"
  fi
fi

echo
echo "== 2. iNetVu software / firmware / tooling on this host =="
FOUND_FILES=$(find /opt /usr/local /srv /home -maxdepth 4 \( -iname '*inetvu*' -o -iname '*c-com*' -o -iname '*satline*' \) -not -path '*/kits/*' 2>/dev/null | head -20)
if [ -n "$FOUND_FILES" ]; then
  warn "iNetVu/C-COM related files found — check versions against fixed 9.11.1.1:"
  echo "$FOUND_FILES" | sed 's/^/         /'
else
  ok "no iNetVu/C-COM/SatLine files in common locations (excluding this kit)"
fi
PKGS=$(dpkg -l 2>/dev/null | grep -icE 'inetvu|c-com.satellite|satline' || true)
[ "${PKGS:-0}" -gt 0 ] && warn "installed packages mention iNetVu/C-COM" || ok "no iNetVu/C-COM packages installed"

echo
echo "== 3. Firmware version markers (if any firmware was downloaded) =="
FWMATCH=$(grep -rIl --include='*9.1*' -e '9\.1[01]' /opt /srv /home/mind 2>/dev/null | grep -ivE 'kits/|\.venv|node_modules' | head -5)
if [ -n "$FWMATCH" ]; then
  echo "$FWMATCH" | while read -r f; do
    V=$(grep -oE '9\.11\.1\.[0-9]+|9\.1[0-9]\.[0-9.]+' "$f" 2>/dev/null | sort -u | head -3 | tr '\n' ' ')
    if echo "$V" | grep -q '9\.11\.1\.'; then ok "$f reports 9.11.1.x (fixed)"; else warn "$f version marker: ${V:-unparsed} — verify against fixed 9.11.1.1"; fi
  done
else
  info "no firmware files with version markers found"
fi

echo
echo "== 4. Firewall posture (management access to ACU subnet) =="
if command -v nft >/dev/null 2>&1; then
  NF=$(nft list ruleset 2>/dev/null | grep -icE 'inetvu|acu' || true)
  info "nftables present; rules mentioning inetvu/acu: ${NF:-0} (informational)"
elif command -v iptables >/dev/null 2>&1; then
  IPT=$(iptables -S 2>/dev/null | grep -icE 'inetvu|acu|:80 ' || true)
  info "iptables present; rules mentioning inetvu/acu/port80: ${IPT:-0} (informational)"
else
  info "no nftables/iptables binary found"
fi

echo
echo "== 5. Hosts file / inventory hints for ACU devices =="
HITS=$(grep -iE 'inetvu|acu|vsat' /etc/hosts 2>/dev/null)
if [ -n "$HITS" ]; then
  warn "/etc/hosts references ACU/VSAT hosts — verify these devices are on firmware >= 9.11.1.1:"
  echo "$HITS" | sed 's/^/         /'
else
  ok "no ACU/VSAT references in /etc/hosts"
fi

echo
hr
if [ "$FINDINGS" -eq 0 ]; then
  echo "VERDICT: no iNetVu 7715 exposure indicators found on this host."
  echo "If your estate still has ACUs, run the inventory steps in README.md —"
  echo "this script cannot see remote devices (by design: no scanning)."
  RC=0
else
  echo "VERDICT: $FINDINGS finding(s). Review each [WARN] above."
  RC=1
fi
hr
exit "$RC"
