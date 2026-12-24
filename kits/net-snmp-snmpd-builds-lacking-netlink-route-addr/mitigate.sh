#!/usr/bin/env bash
# mitigate.sh — DRY-RUN by default. Prints the changes it WOULD make for
# CVE-2026-151973 hardening; applies them only with --apply.
#
# Steps (vendor guidance derived):
#   1. Restrict SNMP access: firewall UDP 161/162 to trusted monitoring hosts only.
#   2. Disable SNMP write access / remove extend entries from snmpd.conf.
#   3. Pin agentaddress to localhost (or a management interface) in snmpd.conf.
#   4. Remind: upgrade to net-snmp 5.10.rc2+ if on 5.10.pre2/5.10.rc1.
#
# Usage: sudo ./mitigate.sh [--apply] [--allow-from <cidr>] [--local-only]
set -u

APPLY=0
ALLOW_FROM=""
LOCAL_ONLY=0
SNMPD_CONF="/etc/snmp/snmpd.conf"

while [ $# -gt 0 ]; do
    case "$1" in
        --apply) APPLY=1; shift ;;
        --allow-from) ALLOW_FROM="${2:-}"; [ -n "$ALLOW_FROM" ] || { echo "--allow-from needs a CIDR"; exit 2; }; shift 2 ;;
        --local-only) LOCAL_ONLY=1; shift ;;
        -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
        *) echo "unknown arg: $1"; exit 2 ;;
    esac
done

run() {
    if [ "$APPLY" = 1 ]; then
        echo "[apply] $*"
        "$@"
    else
        echo "[dry-run] would run: $*"
    fi
}

say() { echo "  $*"; }

echo "== CVE-2026-151973 mitigation (mode: $([ $APPLY = 1 ] && echo APPLY || echo DRY-RUN)) =="

# --- 1. Firewall: restrict UDP 161/162 -------------------------------------
echo
echo "[1] Firewall restriction for UDP 161/162"
if command -v ufw >/dev/null 2>&1; then
    if [ -n "$ALLOW_FROM" ]; then
        run ufw allow proto udp from "$ALLOW_FROM" to any port 161 comment "SNMP CVE-2026-151973 allow"
        run ufw allow proto udp from "$ALLOW_FROM" to any port 162 comment "SNMP traps CVE-2026-151973 allow"
    fi
    if [ "$LOCAL_ONLY" = 1 ] || [ -z "$ALLOW_FROM" ]; then
        run ufw deny in proto udp to any port 161 comment "SNMP block untrusted CVE-2026-151973"
        run ufw deny in proto udp to any port 162 comment "SNMP traps block untrusted CVE-2026-151973"
    fi
elif command -v nft >/dev/null 2>&1; then
    if [ -n "$ALLOW_FROM" ]; then
        say "nft present. Would add: nft add rule inet filter input udp dport {161,162} ip saddr $ALLOW_FROM accept"
    fi
    say "nft present. Would add default-drop for udp dport 161/162 from other sources."
elif command -v firewall-cmd >/dev/null 2>&1; then
    say "firewalld present. Would: firewall-cmd --add-rich-rule 'rule family=ipv4 port port=161 protocol=udp drop'"
else
    say "No known firewall tool found (ufw/nft/firewalld). Manual restriction required."
fi

# --- 2. snmpd.conf hardening ------------------------------------------------
echo
echo "[2] snmpd.conf hardening ($SNMPD_CONF)"
if [ -f "$SNMPD_CONF" ]; then
    cp_backup="$SNMPD_CONF.pre-cve-2026-151973.bak"
    if [ "$APPLY" = 1 ]; then
        [ -f "$cp_backup" ] || run cp -a "$SNMPD_CONF" "$cp_backup"
    else
        echo "[dry-run] would back up $SNMPD_CONF -> $cp_backup"
    fi

    # Disable extend entries (comment them out)
    if grep -qE '^[[:space:]]*extend[[:space:]]' "$SNMPD_CONF" 2>/dev/null; then
        if [ "$APPLY" = 1 ]; then
            run sed -i -E 's/^([[:space:]]*extend[[:space:]])/#\1[disabled CVE-2026-151973] /' "$SNMPD_CONF"
        else
            echo "[dry-run] would comment out 'extend' lines in $SNMPD_CONF (attack surface via EXTEND-MIB SET)"
            grep -nE '^[[:space:]]*extend[[:space:]]' "$SNMPD_CONF" | sed 's/^/[dry-run]   line /'
        fi
    else
        say "no 'extend' entries found (good)."
    fi

    # Remove rw communities
    if grep -qE '^[[:space:]]*(rwcommunity|rwuser)[[:space:]]' "$SNMPD_CONF" 2>/dev/null; then
        if [ "$APPLY" = 1 ]; then
            run sed -i -E 's/^([[:space:]]*)(rwcommunity|rwuser)/#\1\2 [disabled CVE-2026-151973]/' "$SNMPD_CONF"
        else
            echo "[dry-run] would comment out rw community/user lines in $SNMPD_CONF"
            grep -nE '^[[:space:]]*(rwcommunity|rwuser)' "$SNMPD_CONF" | sed 's/^/[dry-run]   line /'
        fi
    else
        say "no rw community/user lines found (good)."
    fi

    # Pin agentaddress to localhost
    if grep -qE '^[[:space:]]*agentaddress' "$SNMPD_CONF" 2>/dev/null; then
        if grep -qE '^[[:space:]]*agentaddress[[:space:]]+(0\.0\.0\.0|udp:0\.0\.0\.0|::|udp:161)' "$SNMPD_CONF" 2>/dev/null; then
            if [ "$APPLY" = 1 ]; then
                run sed -i -E 's/^([[:space:]]*agentaddress[[:space:]]*).*/\1127.0.0.1:161 [pinned CVE-2026-151973]/' "$SNMPD_CONF"
            else
                echo "[dry-run] would pin agentaddress to 127.0.0.1:161 in $SNMPD_CONF"
            fi
        else
            say "agentaddress not bound to all interfaces (ok)."
        fi
    else
        say "no agentaddress line; default may be localhost. Verify with check_exposure.sh."
    fi
else
    say "$SNMPD_CONF not found; skipping conf hardening."
fi

# --- 3. Restart agent --------------------------------------------------------
echo
echo "[3] Restart snmpd if running"
if pgrep -x snmpd >/dev/null 2>&1; then
    if [ "$APPLY" = 1 ]; then
        run systemctl restart snmpd 2>/dev/null || run service snmpd restart 2>/dev/null || say "restart failed - do it manually"
    else
        echo "[dry-run] would restart snmpd (systemctl restart snmpd or service snmpd restart)"
    fi
else
    say "snmpd not running; nothing to restart."
fi

# --- 4. Upgrade reminder -----------------------------------------------------
echo
echo "[4] Upgrade"
cat <<'EOF'
  If this host runs net-snmp 5.10.pre2 or 5.10.rc1 (source build or custom package):
  upgrade to 5.10.rc2 or later (released 2026-12-11 per the GHSA-6wr7-vrc6-9j96 advisory).
  Distro packages: watch for Red Hat/Debian/Ubuntu/SUSE advisories (none found as of 2026-12-14).
EOF

echo
if [ "$APPLY" = 1 ]; then
    echo "DONE (applied). Re-run check_exposure.sh to verify."
else
    echo "DRY-RUN complete. Nothing was changed. Re-run with --apply to execute."
fi
exit 0
