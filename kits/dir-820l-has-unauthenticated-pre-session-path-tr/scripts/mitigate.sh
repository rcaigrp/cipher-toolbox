#!/usr/bin/env bash
# mitigate.sh — interim hardening for CVE-2026-151066 (DIR-820L pre-auth path traversal).
# The real fix is device replacement (product is EOL — D-Link SAP10264, no firmware fix).
# DRY-RUN BY DEFAULT. Nothing changes unless you pass --apply.
# Designed to run on the router itself or a gateway/firewall you administer.
set -u

APPLY=false
[[ "${1:-}" == "--apply" ]] && APPLY=true

say() { if $APPLY; then echo "[APPLY] $*"; eval "$@"; else echo "[DRY-RUN] would run: $*"; fi; }

echo "== CVE-2026-151066 mitigation (APPLY=$APPLY) =="
echo "Reminder: DIR-820L family is End-of-Life. These steps reduce exposure;"
echo "          they do NOT fix the bug. Replacement is the only real mitigation."
echo

# 0. Pre-flight: only act if this looks like the target device (avoid locking out a server)
if pgrep -af 'jjhttpd' >/dev/null 2>&1; then
    echo "[ok] jjhttpd process detected — proceeding with router-targeted steps."
    ON_TARGET=true
else
    echo "[!] jjhttpd not found on this host. Router-specific steps below are shown"
    echo "    for your reference (run them on the router/gateway), nothing will match here."
    ON_TARGET=false
fi
echo

# 1. Block WAN-side access to the router admin UI (LAN stays reachable).
#    Interface names vary per firmware (eth0/wan/br0 = LAN on many D-Link builds);
#    adjust WAN_IF accordingly. This is a mitigation, applied to the router's INPUT chain.
if $ON_TARGET; then
    WAN_IF="$(ip -4 route show default 2>/dev/null | awk '{print $5; exit}')"
    WAN_IF="${WAN_IF:-<WAN-IF>}"
    say "iptables -C INPUT -i ${WAN_IF} -p tcp --dport 80 -j DROP 2>/dev/null || iptables -A INPUT -i ${WAN_IF} -p tcp --dport 80 -j DROP"
    say "iptables -C INPUT -i ${WAN_IF} -p tcp --dport 443 -j DROP 2>/dev/null || iptables -A INPUT -i ${WAN_IF} -p tcp --dport 443 -j DROP"
else
    echo "[DRY-RUN] would run (on the router): iptables -A INPUT -i <WAN-IF> -p tcp --dport 80 -j DROP"
    echo "[DRY-RUN] would run (on the router): iptables -A INPUT -i <WAN-IF> -p tcp --dport 443 -j DROP"
fi
echo

# 2. On an upstream firewall/router you control: drop everything from WAN to the
#    router's admin address (shown as an example; adapt to your firewall tooling).
echo "[NOTE] On your perimeter firewall: deny WAN -> DIR-820L admin IP, tcp/80,443."
echo "       Example (nftables): nft add rule inet filter input ip saddr != 192.168.0.0/24 tcp dport {80,443} ip daddr <ROUTER-IP> drop"
echo

# 3. Isolation guidance (manual — firmware-dependent, cannot be scripted safely here):
echo "[MANUAL] Move the DIR-820L to an isolated VLAN/segment with no route to"
echo "         internal systems. If it is the gateway, replace it — nothing else"
echo "         to script here."
echo

# 4. Evidence-preservation check: look for signs a root-file write already happened.
#    Read-only. Any hit = treat device as compromised; rebuild/replace, do not reboot-and-hope.
if $ON_TARGET; then
    echo "[check] looking for unexpected files a traversal write could have left (e.g. /var/tmp/passwd):"
    say "ls -la /var/tmp/passwd 2>/dev/null && echo '  ^ FOUND — device likely targeted; replace/rebuild'"
    say "find /var/tmp /tmp -newer /etc/passwd -type f -ls 2>/dev/null | head"
else
    echo "[check] skipped (not the target device)."
fi
echo

if $APPLY; then echo "Done. Verify admin UI is unreachable from WAN, reachable from LAN."; else echo "DRY-RUN complete. Re-run with --apply to make changes."; fi