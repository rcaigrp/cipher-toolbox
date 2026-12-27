#!/usr/bin/env bash
# CVE-2026-160415 read-only exposure check for THIS machine.
# Volumio < 4.264: unauthenticated OS command injection via Socket.IO callMethod
# on TCP/3000 (runs as root/volumio user). Fixed in 4.264 (2026-12-26).
#
# READ-ONLY: inspects local install, version, listeners and firewall state.
# Does not change anything, does not contact the network, does not exploit.
set -u
KIT="$(cd "$(dirname "$0")" && pwd)"

echo "=================================================================="
echo " CVE-2026-160415 exposure check — THIS host only (read-only)"
echo " Volumio < 4.264 unauth OS command injection via Socket.IO"
echo " callMethod on TCP/3000. Fixed in 4.264 (2026-12-26)."
echo "=================================================================="
echo

VER_AFFECTED=0
VER_FIXED=0
VER_UNKNOWN=0
VOLUMIO_FOUND=0
PORT3000_LISTENING=0
PORT3000_EXPOSED=0

# ----------------------------------------------------------------------
# [1] Is Volumio installed / running here?
# ----------------------------------------------------------------------
echo "[1] Volumio footprint on this machine"
# Filter out this script's own process tree: the kit's directory name and
# command line can contain "volumio", which would false-positive a Volumio
# process on any machine running this check.
SELF_PID="$$"
SELF_PIDS="$SELF_PID $(ps -o pid= --ppid "$SELF_PID" 2>/dev/null | tr -d ' ')"
VOLUMIO_PROCS="$(ps -eo pid,user,args 2>/dev/null \
    | grep -iE 'volumio|volumio3-backend' | grep -v grep | grep -vw 'grep' || true)"
if [ -n "$VOLUMIO_PROCS" ]; then
    VOLUMIO_PROCS="$(printf '%s\n' "$VOLUMIO_PROCS" | while IFS= read -r line; do
        keep=1
        for p in $SELF_PIDS; do
            echo "$line" | grep -qE "^ *$p " && keep=0 && break
        done
        [ "$keep" -eq 1 ] && echo "$line"
    done || true)"
fi
VOLUMIO_DIRS=""
for d in /etc/volumio /opt/volumio* /var/www/volumio* /home/volumio /data/volumio* /volumio*; do
    [ -e "$d" ] && VOLUMIO_DIRS="$VOLUMIO_DIRS $d"
done
if [ -n "$VOLUMIO_DIRS" ]; then
    echo "    Volumio-related paths present:"
    for d in $VOLUMIO_DIRS; do echo "        $d"; done
else
    echo "    No volumio install directories found."
fi
echo

# ----------------------------------------------------------------------
# [2] Version vs the fixed version (4.264)
# ----------------------------------------------------------------------
echo "[2] Installed version vs fixed version (4.264)"
VERSION=""
# Try the usual read-only sources for a Volumio build version.
if [ -r /etc/os-release ]; then
    # Volumio's os-release carries VERSION= like "4.2xx". Only trust it when
    # it looks like a Volumio OS release (major 4, minor in the 2xx/3xx range)
    # so generic distros like Debian ("VERSION=13 (trixie)") are not mistaken
    # for a Volumio build.
    OS_VER="$(grep -E '^VERSION=' /etc/os-release 2>/dev/null | head -1 | cut -d'"' -f2 || true)"
    OS_NUM="$(echo "$OS_VER" | grep -oE '^[0-9]+\.[0-9]+' || true)"
    if [ -n "$OS_NUM" ]; then
        OS_MAJ="${OS_NUM%%.*}"; OS_MIN="${OS_NUM#*.}"
        if [ "$OS_MAJ" -eq 4 ] && [ "$OS_MIN" -ge 200 ] 2>/dev/null; then
            VERSION="$OS_VER"
            VOLUMIO_FOUND=1
        fi
    fi
fi
for f in /etc/volumio/release /etc/volumio/version /opt/volumio/version; do
    [ -z "$VERSION" ] && [ -r "$f" ] && VERSION="$(head -1 "$f" 2>/dev/null || true)"
done
if command -v volumio >/dev/null 2>&1; then
    VCLI="$(volumio --version 2>/dev/null | head -1 || true)"
    [ -n "$VCLI" ] && VERSION="$VCLI"
fi
# Test hook: VOLUMIO_VERSION_OVERRIDE lets test.sh exercise the version
# verdict logic without a real Volumio install. Never set this in production.
if [ -n "${VOLUMIO_VERSION_OVERRIDE:-}" ]; then
    VERSION="$VOLUMIO_VERSION_OVERRIDE"
    VOLUMIO_FOUND=1   # treat override as "Volumio present" so version verdict runs
    echo "    (using VOLUMIO_VERSION_OVERRIDE for testing: $VERSION)"
fi
if [ -n "$VERSION" ]; then
    echo "    Detected version string: $VERSION"
    # Extract a numeric version like 4.264 / 3.9xx
    NUMVER="$(echo "$VERSION" | grep -oE '[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1 || true)"
    if [ -n "$NUMVER" ]; then
        MAJ="$(echo "$NUMVER" | cut -d. -f1)"
        MIN="$(echo "$NUMVER" | cut -d. -f2)"
        # affected if MAJ<4 OR (MAJ==4 AND MIN<264). Compare numerically.
        if [ "$MAJ" -lt 4 ] 2>/dev/null; then
            VER_AFFECTED=1
        elif [ "$MAJ" -eq 4 ] 2>/dev/null && [ "$MIN" -lt 264 ] 2>/dev/null; then
            VER_AFFECTED=1
        elif [ "$MAJ" -eq 4 ] 2>/dev/null && [ "$MIN" -ge 264 ] 2>/dev/null; then
            VER_FIXED=1
        else
            VER_UNKNOWN=1
        fi
    else
        VER_UNKNOWN=1
    fi
else
    echo "    Could not determine a Volumio version on this host."
    VER_UNKNOWN=1
fi
echo

# ----------------------------------------------------------------------
# [3] Is TCP/3000 listening, and on which interface?
# ----------------------------------------------------------------------
echo "[3] TCP/3000 listener state"
LISTEN_OUT="$( (ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null) | grep -E '[:.]3000\b' || true)"
if [ -n "$LISTEN_OUT" ]; then
    PORT3000_LISTENING=1
    echo "    Listener(s) on port 3000:"
    echo "$LISTEN_OUT" | sed 's/^/        /'
    # Exposed = bound on a non-loopback address (0.0.0.0, ::, or a real IP)
    if echo "$LISTEN_OUT" | grep -qE '0\.0\.0\.0:3000|\[::\]:3000|\*:3000'; then
        PORT3000_EXPOSED=1
        echo "    ** BOUND ON ALL INTERFACES — reachable from the network."
    elif echo "$LISTEN_OUT" | grep -qE '127\.0\.0\.1:3000|::1:3000'; then
        echo "    Bound to loopback only — not network-reachable locally."
    else
        # Bound to a specific non-loopback IP
        PORT3000_EXPOSED=1
        echo "    Bound to a specific non-loopback address — reachable from networks that can route to it."
    fi
else
    echo "    Nothing listening on TCP/3000 on this host."
fi
echo

# ----------------------------------------------------------------------
# [4] Firewall state for port 3000 (read-only)
# ----------------------------------------------------------------------
echo "[4] Firewall state for port 3000"
FW_RULE_3000=""
if command -v ufw >/dev/null 2>&1; then
    UFW_STATUS="$(ufw status 2>/dev/null || true)"
    if echo "$UFW_STATUS" | grep -qE 'inactive|disabled'; then
        echo "    ufw is INACTIVE — no local firewall filtering."
    else
        FW_RULE_3000="$(echo "$UFW_STATUS" | grep -E '3000' || true)"
        if [ -n "$FW_RULE_3000" ]; then
            echo "    ufw rules mentioning 3000:"; echo "$FW_RULE_3000" | sed 's/^/        /'
        else
            echo "    ufw active but NO explicit rule for 3000 (default policy governs)."
        fi
    fi
fi
if command -v iptables >/dev/null 2>&1; then
    IPT_3000="$(iptables -S 2>/dev/null | grep -E '\-\-dport 3000|3000' || true)"
    if [ -n "$IPT_3000" ]; then
        echo "    iptables rules mentioning 3000:"; echo "$IPT_3000" | sed 's/^/        /'
    else
        echo "    iptables: no rule explicitly referencing 3000."
    fi
fi
if command -v nft >/dev/null 2>&1; then
    NFT_3000="$(nft list ruleset 2>/dev/null | grep -E '3000' || true)"
    [ -n "$NFT_3000" ] && { echo "    nftables rules mentioning 3000:"; echo "$NFT_3000" | sed 's/^/        /'; }
fi
echo

# ----------------------------------------------------------------------
# Verdict
# ----------------------------------------------------------------------
echo "================ VERDICT ================"
if [ "$VOLUMIO_FOUND" -eq 0 ] && [ "$PORT3000_LISTENING" -eq 0 ]; then
    echo "NOT EXPOSED (likely)."
    echo "  No Volumio footprint and nothing on TCP/3000 on this host."
    echo "  This machine does not look like a Volumio appliance; CVE-2026-160415 does not apply here."
    echo "  NOTE: this check only covers THIS machine. Volumio devices elsewhere on the"
    echo "  network still need inventory + upgrade (see hunt.md section 4)."
    EXIT=0
elif [ "$VER_FIXED" -eq 1 ]; then
    echo "PATCHED."
    echo "  Volumio version >= 4.264 detected. The callMethod injection is fixed."
    echo "  Still recommended: keep TCP/3000 off untrusted networks (see mitigate.sh)."
    EXIT=0
elif [ "$VER_AFFECTED" -eq 1 ]; then
    echo "AFFECTED — UPGRADE REQUIRED."
    echo "  Volumio version < 4.264. Upgrade to 4.264 or later immediately."
    if [ "$PORT3000_EXPOSED" -eq 1 ]; then
        echo "  AND TCP/3000 is network-reachable: CRITICAL. Patch + block 3000 now."
    fi
    echo "  Run mitigate.sh (dry-run first) to harden while you schedule the upgrade."
    EXIT=2
elif [ "$PORT3000_LISTENING" -eq 1 ]; then
    echo "INDETERMINATE — investigate."
    echo "  Something listens on TCP/3000 but it is not confirmed to be Volumio,"
    echo "  or the version could not be read. Port 3000 is shared by many apps."
    echo "  Confirm the owning process and, if it is Volumio, its version."
    EXIT=1
else
    echo "NOT EXPOSED on this host (no Volumio footprint, no TCP/3000 listener)."
    echo "  CVE-2026-160415 does not apply to this machine. Inventory other devices."
    EXIT=0
fi
echo "========================================="
exit "$EXIT"
