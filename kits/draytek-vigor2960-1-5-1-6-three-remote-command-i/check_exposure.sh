#!/usr/bin/env bash
# check_exposure.sh — READ-ONLY exposure check for DrayTek Vigor2960 1.5.1.6
# mainfunction.cgi command-injection trio (CVE-2026-155181/155182/155183).
#
# WHAT THIS DOES: inspects THIS host only. It does NOT scan, connect to, or touch
# any other machine, and does not send any probe to a router. It checks:
#   1. Whether this host appears to be a Vigor2960 (local firmware marker files).
#   2. Local listening services that could be an admin UI exposed on a WAN/other
#      interface (e.g. a reverse-proxy or the device's own httpd).
#   3. Any locally stored DrayTek firmware/version info.
# It prints a clear verdict. Read-only: it changes nothing.
#
# Usage: ./check_exposure.sh            (run on the admin workstation, or on the
#                                        router itself if you have a shell there)

set -u

BOLD=$(tput bold 2>/dev/null || true); RED=$(tput setaf 1 2>/dev/null || true)
YEL=$(tput setaf 3 2>/dev/null || true); GRN=$(tput setaf 2 2>/dev/null || true); RST=$(tput sgr0 2>/dev/null || true)
[ -t 1 ] || { BOLD=; RED=; YEL=; GRN=; RST=; }

echo "${BOLD}DrayTek Vigor2960 exposure check (read-only)${RST}"
echo "Host: $(hostname)   Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "----------------------------------------------------------------"

verdict="UNKNOWN"
findings=0

# --- 1. Is this host a Vigor2960? Look for local firmware marker files. ---
echo "${BOLD}[1] Device identity${RST}"
vigor_hits=0
for p in /etc/version /etc/firmware_version /var/etc/version /rom/etc/version /etc/draytek*; do
  if [ -e "$p" ]; then
    echo "  found: $p"
    vigor_hits=$((vigor_hits+1))
  fi
done
if [ "$vigor_hits" -gt 0 ]; then
  echo "  ${YEL}This host looks like it may be a DrayTek device. Check the version above.${RST}"
  findings=$((findings+1))
else
  echo "  No DrayTek firmware marker files found on this host (expected on a normal workstation)."
fi

# --- 2. Local listening services that could expose an admin UI. ---
echo "${BOLD}[2] Local listening services (this host only)${RST}"
listen_out=""
if command -v ss >/dev/null 2>&1; then
  listen_out=$(ss -tlnp 2>/dev/null)
elif command -v netstat >/dev/null 2>&1; then
  listen_out=$(netstat -tlnp 2>/dev/null)
fi
if [ -z "$listen_out" ]; then
  echo "  (could not enumerate listeners; ss/netstat unavailable or no permission)"
else
  # Show listeners bound to a non-loopback address on web/CGI-ish ports.
  suspicious=$(echo "$listen_out" | grep -E ':(80|443|8080|8443|8000|8001)\b' | grep -vE '127\.0\.0\.1|::1|\[::1\]' || true)
  if [ -n "$suspicious" ]; then
    echo "  ${YEL}Web/CGI-ish service listening on a non-loopback interface:${RST}"
    echo "$suspicious" | sed 's/^/    /'
    echo "  If this host fronts the router admin UI, ensure it is NOT reachable from WAN."
    findings=$((findings+1))
  else
    echo "  No web/CGI-ish listener on a non-loopback interface (ports 80/443/8080/8443/8000-8001)."
  fi
fi

# --- 3. Locally stored firmware / version info about a Vigor. ---
echo "${BOLD}[3] Stored DrayTek firmware / version info${RST}"
fw_files=$(grep -rilE "draytek|vigor" /etc 2>/dev/null | head -5 || true)
if [ -n "$fw_files" ]; then
  echo "  Files mentioning DrayTek/Vigor under /etc:"
  echo "$fw_files" | sed 's/^/    /'
  echo "  ${YEL}Review these for a firmware version. Fixed version is 1.5.1.7.${RST}"
  findings=$((findings+1))
else
  echo "  No DrayTek/Vigor references found under /etc."
fi

# --- Verdict ---
echo "----------------------------------------------------------------"
if [ "$findings" -eq 0 ]; then
  verdict="OK"
  echo "${GRN}${BOLD}VERDICT: OK${RST} — no Vigor2960 exposure indicators found on this host."
  echo "This check is host-local only. To assess the router itself, run it on the"
  echo "router (if it has a shell) or review the device config/web UI manually."
elif [ "$findings" -le 1 ]; then
  verdict="REVIEW"
  echo "${YEL}${BOLD}VERDICT: REVIEW${RST} — $findings item(s) to review. See above."
else
  verdict="ATTENTION"
  echo "${RED}${BOLD}VERDICT: ATTENTION${RST} — $findings item(s) need review. See above."
fi
echo "Reminder: the 3 CVE'd flaws need an authenticated admin session (CVSS PR:H)."
echo "Fixed firmware: 1.5.1.7. The unauthenticated auth-bypass sibling has NO CVE and"
echo "is NOT fixed in firmware — apply ACLs (see mitigate.sh)."
exit 0