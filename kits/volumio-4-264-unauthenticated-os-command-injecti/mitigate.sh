#!/usr/bin/env bash
# CVE-2026-160415 hardening / workaround steps for Volumio devices.
# DRY-RUN by default: prints what it WOULD change and touches nothing.
# Real changes only with an explicit --apply flag (needs root).
#
# Vendor guidance behind these steps:
#   - Patch: upgrade to Volumio OS 4.264 (released 2026-12-26, Raspberry Pi
#     changelog; per-device patched builds for other hardware unconfirmed).
#   - Compensating control: never expose TCP/3000 beyond a trusted LAN.
#     The vuln needs no auth, so network reachability IS the exploit path.
set -u

APPLY=0
if [ "${1:-}" = "--apply" ]; then
    APPLY=1
elif [ "$#" -gt 0 ]; then
    echo "Usage: $0 [--apply]"
    echo "  (no flag)  dry-run: print planned changes only, change nothing"
    echo "  --apply    execute the changes (requires root)"
    exit 2
fi

say() {
    if [ "$APPLY" -eq 1 ]; then
        echo "[APPLY] $*"
    else
        echo "[DRY-RUN] would: $*"
    fi
}
run() {
    # run <description> <command...>
    local desc="$1"; shift
    if [ "$APPLY" -eq 1 ]; then
        echo "[APPLY] $desc"
        "$@"
    else
        echo "[DRY-RUN] would run: $desc"
        echo "          command: $*"
    fi
}

echo "=================================================================="
echo " CVE-2026-160415 Volumio hardening (dry-run unless --apply)"
echo "=================================================================="
echo

# ----------------------------------------------------------------------
# [0] Preflight
# ----------------------------------------------------------------------
if [ "$APPLY" -eq 1 ] && [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: --apply needs root. Re-run with sudo, or stay in dry-run."
    exit 1
fi

echo "--- Step 1: confirm this host is (or should be) a Volumio device ---"
echo "  The commands below assume this script is being run ON the Volumio"
echo "  device itself (or an admin workstation acting on its firewall for"
echo "  the segment the device lives in). If this is NOT a Volumio host,"
echo "  use check_exposure.sh to confirm and skip --apply here."
echo

# ----------------------------------------------------------------------
# [1] Block all non-trusted access to TCP/3000
# ----------------------------------------------------------------------
echo "--- Step 2: restrict TCP/3000 to a trusted management segment ---"
TRUSTED_CIDR="${VOLUMIO_TRUSTED_CIDR:-192.168.83.0/24}"
echo "  Trusted management CIDR in use: $TRUSTED_CIDR"
echo "  (override with: VOLUMIO_TRUSTED_CIDR=10.0.0.0/8 $0 --apply)"
echo
say "block inbound TCP/3000 from everywhere EXCEPT $TRUSTED_CIDR (host firewall)"
if command -v ufw >/dev/null 2>&1; then
    run "ufw: allow 3000 from trusted CIDR only" ufw allow from "$TRUSTED_CIDR" to any port 3000 proto tcp
    run "ufw: deny other inbound 3000 (inserted before any broad allow)" \
        sh -c "ufw insert 1 deny proto tcp to any port 3000"
    echo "  NOTE: with ufw, the deny rule must be inserted BEFORE any existing"
    echo "  'allow 3000' rule; review 'ufw status numbered' afterwards."
elif command -v iptables >/dev/null 2>&1; then
    run "iptables: accept 3000 from trusted CIDR" \
        iptables -I INPUT 1 -p tcp --dport 3000 -s "$TRUSTED_CIDR" -j ACCEPT
    run "iptables: drop other 3000" \
        iptables -A INPUT -p tcp --dport 3000 -j DROP
    echo "  NOTE: rules are not persistent across reboot; persist with your"
    echo "  distro's mechanism (netfilter-persistent, iptables-save, etc.)."
else
    echo "  No ufw/iptables found. Prefer blocking at the upstream firewall/"
    echo "  router: deny WAN->LAN TCP/3000 and any port-forward to the device."
fi
echo
say "remove any existing router port-forward / DMZ mapping for TCP/3000 (manual, at the router)"
echo

# ----------------------------------------------------------------------
# [2] Upgrade guidance (not automated — firmware updates are device-specific)
# ----------------------------------------------------------------------
echo "--- Step 3: upgrade to Volumio OS 4.264 or later ---"
echo "  Manual on the device: Volumio UI -> Settings -> updates, or the"
echo "  documented OS re-flash path for your hardware model. This kit does"
echo "  NOT automate firmware updates."
echo "  - 4.264 changelog (2026-12-26) is Raspberry-Pi-only in public notes;"
echo "    confirm your model's patched build before declaring the device fixed."
echo "  - Fix reference: volumio3-backend commit"
echo "    96d25e92be38834f207995ad86274a4f4aa36dbc (PR #368)."
echo

# ----------------------------------------------------------------------
# [3] Detection deployment reminder
# ----------------------------------------------------------------------
echo "--- Step 4: deploy detection (manual) ---"
say "install detection/volumio_callmethod.rules into your Suricata ruleset"
say "install detection/*.yml into your Sigma/EDR pipeline"
say "add the hunt.md queries to your SIEM hunt schedule for 30 days"
echo

# ----------------------------------------------------------------------
# [4] Post-apply verification hints
# ----------------------------------------------------------------------
echo "--- Step 5: verify after applying ---"
echo "  - re-run check_exposure.sh: TCP/3000 should be reachable only from"
echo "    the trusted CIDR"
echo "  - 'ss -tlnp | grep :3000' still shows the listener (the service is"
echo "    needed locally) but the firewall should drop non-trusted sources"
echo "  - from an UNTRUSTED test host: connection to <device>:3000 must fail"
echo

if [ "$APPLY" -eq 1 ]; then
    echo "DONE (apply mode). Review firewall state: ufw status numbered / iptables -S"
else
    echo "DRY-RUN complete. Nothing was changed. Re-run with --apply to execute"
    echo "(and set VOLUMIO_TRUSTED_CIDR to your real management segment first)."
fi
