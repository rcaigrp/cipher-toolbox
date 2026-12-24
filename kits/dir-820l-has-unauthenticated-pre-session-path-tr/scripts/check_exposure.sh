#!/usr/bin/env bash
# check_exposure.sh — CVE-2026-151066 (D-Link DIR-820L jjhttpd pre-auth path traversal)
# READ-ONLY exposure check for THIS machine. Changes nothing, sends no attack traffic.
# Usage: ./check_exposure.sh [--admin-port PORT]
set -u

PORT="${2:-80}"
if [[ "${1:-}" == "--admin-port" ]]; then PORT="${2:-80}"; fi

echo "== CVE-2026-151066 exposure check (this host only, read-only) =="
echo "Date: $(date -u '+%F %T UTC')"
verdict="NOT EXPOSED"
reasons=()

# 1. Is this box a D-Link DIR-820L? (device-side check; harmless on a server)
if [[ -r /proc/cpuinfo ]]; then
    model=""
    # /tmp/dlink_model is an explicit override (e.g. for testing or for a
    # management host checking a named device); it wins over the local DMI string.
    if [[ -r /tmp/dlink_model ]]; then
        model=$(cat /tmp/dlink_model 2>/dev/null || true)
    elif [[ -r /sys/devices/virtual/dmi/id/product_name ]]; then
        model=$(cat /sys/devices/virtual/dmi/id/product_name 2>/dev/null || true)
    fi
    if grep -qiE 'dlink|dir-?820l' <<<"$model" 2>/dev/null; then
        verdict="EXPOSED"; reasons+=("device model string matches D-Link: $model")
    fi
fi

# 2. jjhttpd process running here?
if command -v pgrep >/dev/null 2>&1; then
    if pgrep -af 'jjhttpd' >/dev/null 2>&1; then
        verdict="EXPOSED"; reasons+=("process matching 'jjhttpd' is running on this host")
    fi
fi

# 3. Is an HTTP service listening on the router admin port, and does its banner
#    look like jjhttpd / D-Link? We only connect to 127.0.0.1 or the host's own IP.
listen_info=$( (ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null) | grep -E "[:.]${PORT}\b" || true)
if [[ -n "$listen_info" ]]; then
    echo "-- listener on port $PORT: $(echo "$listen_info" | head -2)"
    # banner grab from a local address only; a normal GET of "/" is not an attack
    myips=$(hostname -I 2>/dev/null || true)
    for ip in 127.0.0.1 $myips; do
        banner=$(timeout 3 bash -c "exec 3<>/dev/tcp/${ip}/${PORT} && printf 'GET / HTTP/1.0\r\nHost: %s\r\n\r\n' x >&3 && head -1 <&3" 2>/dev/null || true)
        [[ -n "$banner" ]] && { echo "-- banner from ${ip}:${PORT}: $banner"; break; }
    done
    if grep -qiE 'jjhttpd|dlink|dir-?820l' <<<"${banner:-}"; then
        verdict="EXPOSED"; reasons+=("HTTP service on port $PORT banners as jjhttpd/D-Link")
    elif [[ -n "${banner:-}" ]]; then
        echo "-- banner did not identify jjhttpd/D-Link (inconclusive for this host)"
    fi
fi

echo
echo "-- summary --"
if [[ "$verdict" == "EXPOSED" ]]; then
    for r in "${reasons[@]}"; do echo "  [!] $r"; done
    echo
    echo "VERDICT: EXPOSED — this host matches the CVE-2026-151066 profile."
    echo "NOTE: DIR-820L is End-of-Life (D-Link SAP10264); no firmware fix exists."
    echo "ACTION: replace the device. Interim: block WAN access to the admin UI,"
    echo "        isolate on a dedicated VLAN, treat any root-file write as compromise."
    exit 1
else
    echo "  No D-Link DIR-820L indicators found on this host."
    echo
    echo "VERDICT: NOT EXPOSED — no DIR-820L/jjhttpd evidence on THIS machine."
    echo "(This says nothing about other devices on your network — check the router inventory.)"
    exit 0
fi