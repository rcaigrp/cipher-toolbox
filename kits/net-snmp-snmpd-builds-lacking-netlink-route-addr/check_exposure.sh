#!/usr/bin/env bash
# check_exposure.sh — READ-ONLY exposure check for CVE-2026-151973
# (Net-SNMP snmpd 5.10.pre2..5.10.rc1 builds lacking netlink/route/addr.h drop
#  the mibII VACM access-control modules -> unauth SNMPv1/v2c SET to
#  NET-SNMP-EXTEND-MIB = command execution as the snmpd user).
#
# Checks THIS machine only. Makes no changes, contacts no other host.
# Usage: ./check_exposure.sh [--json]
set -u

usage() {
    cat <<'EOF'
check_exposure.sh - READ-ONLY exposure check for CVE-2026-151973
(Net-SNMP snmpd 5.10.pre2..5.10.rc1 builds lacking netlink/route/addr.h drop
the mibII VACM access-control modules -> unauth SNMPv1/v2c SET to
NET-SNMP-EXTEND-MIB = command execution as the snmpd user).

Checks THIS machine only. Makes no changes and contacts no other host.

Usage: check_exposure.sh [--json] [-h|--help]

  --json      Emit findings as a JSON object on stdout instead of the
              human-readable report (same checks either way).
  -h, --help  Show this help and exit.

Exit status: 0 always (this is a report, not a pass/fail gate). Read the
"== Verdict ==" section, or .findings[] in --json output.
EOF
}

JSON=0
while [ $# -gt 0 ]; do
    case "$1" in
        --json) JSON=1; shift ;;
        -h|--help) usage; exit 0 ;;
        *) echo "unknown arg: $1" >&2; echo "try: $0 --help" >&2; exit 2 ;;
    esac
done

FINDINGS=()
add() { FINDINGS+=("$1"); }

hr() { [ "$JSON" = 1 ] || echo "--------------------------------------------------------"; }
out() { [ "$JSON" = 1 ] || echo "$@"; }

# addr_is_all_interfaces <agentaddress line> — true when the line binds every
# interface (0.0.0.0 / :: / [::] / a bare address-only form / no address at all).
addr_is_all_interfaces() {
    local line="${1%%#*}" tok
    case "$line" in *[[:space:]]agentaddress*|agentaddress*) ;; *) return 1 ;; esac
    tok="$(printf '%s\n' "$line" \
        | sed -E 's/^[[:space:]]*agentaddress[[:space:]]*//' \
        | awk '{print $1}')"
    [ -z "$tok" ] && return 0        # bare 'agentaddress' -> default (all interfaces)
    case "$tok" in
        0.0.0.0*)                  return 0 ;;
        udp:0.0.0.0*|tcp:0.0.0.0*) return 0 ;;
        '::'|'udp::'|'tcp::')      return 0 ;;
        udp:[[]::[]]*|tcp:[[]::[]]*|[[]::[]]*) return 0 ;;
        161|162|udp:161|udp:162|tcp:161|tcp:162) return 0 ;;
    esac
    return 1
}

# --- 1. Locate snmpd binaries ---------------------------------------------
SNMPD_BINS=()
for p in /usr/sbin/snmpd /usr/local/sbin/snmpd /usr/bin/snmpd /sbin/snmpd; do
    [ -x "$p" ] && SNMPD_BINS+=("$p")
done
# plus anything else that looks like snmpd in common paths
while IFS= read -r p; do
    case " ${SNMPD_BINS[*]-} " in *" $p "*) ;; *) SNMPD_BINS+=("$p");; esac
done < <(find /opt /usr/local /usr/lib -maxdepth 4 -type f -name snmpd -perm -u+x 2>/dev/null)

if [ ${#SNMPD_BINS[@]} -eq 0 ]; then
    add "INFO:no snmpd binary found in standard paths (net-snmp may not be installed). Nothing to check."
fi

hr
out "== CVE-2026-151973 exposure check (READ-ONLY) =="
out "Date: $(date -Is 2>/dev/null || date)"
out ""

# --- 2. Per-binary version / build checks ---------------------------------
for bin in ${SNMPD_BINS[@]-}; do
    out "Binary: $bin"
    ver="$( "$bin" -v 2>/dev/null | grep -i 'NET-SNMP version' | head -1 | awk '{print $NF}' )"
    [ -z "$ver" ] && ver="$(strings "$bin" 2>/dev/null | grep -m1 -oE '^5\.[0-9]+(\.[0-9a-z]+)+' )"
    out "  version string : ${ver:-unknown}"

    # Version range from the advisory: 5.10.pre2 through 5.10.rc1 (fix = 5.10.rc2)
    case "$ver" in
        5.10.pre2|5.10.pre3|5.10.rc1|5.10.rc1*)
            add "CRITICAL:$bin reports version $ver (inside vulnerable range 5.10.pre2-5.10.rc1)" ;;
        5.10|5.10.rc2|5.11*)
            out "  version        : outside vulnerable range per advisory (fixed 5.10.rc2+)" ;;
        *)
            out "  version        : not in the documented vulnerable range; verify against advisory manually" ;;
    esac

    # VACM module compiled in? On distro builds the strings live in the
    # linked net-snmp libraries, not the snmpd executable itself.
    vacm_hits=0
    for target in "$bin" $(ldd "$bin" 2>/dev/null | grep -oE '/[^ ]*libnetsnmp[^ ]*' 2>/dev/null); do
        [ -f "$target" ] || continue
        if strings "$target" 2>/dev/null | grep -qi 'vacm'; then
            vacm_hits=1
            out "  VACM strings     : present in $target"
            break
        fi
    done
    if [ "$vacm_hits" != 1 ]; then
        add "WARN:$bin (and its linked net-snmp libs) show no VACM strings - may be a build that dropped access control; verify with 'net-snmp-config --configure-args' and a VACM canary (hunt.md section 5)"
    fi

    # Build config: did the build have libnl route/addr headers?
    cfg="$(command -v net-snmp-config 2>/dev/null)"
    if [ -n "$cfg" ]; then
        if "$cfg" --configure-args 2>/dev/null | grep -qiE 'with-out-mib-modules=[^ ]*vacm'; then
            add "CRITICAL:$bin was built with --with-out-mib-modules including vacm (VACM explicitly excluded)"
        fi
    fi

    # Linked libraries (static builds show nothing)
    if command -v ldd >/dev/null 2>&1; then
        libs="$(ldd "$bin" 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
        out "  linked libs      : ${libs:-static or unreadable}"
    fi
    hr
done

# --- 3. Running agent(s) ---------------------------------------------------
out "Running processes:"
if command -v pgrep >/dev/null 2>&1; then
    pids="$(pgrep -x snmpd 2>/dev/null || true)"
else
    pids="$(ps -eo comm= 2>/dev/null | awk '$1=="snmpd"' | true)"
fi
if [ -n "${pids:-}" ]; then
    for pid in $pids; do
        exe="$(readlink -f "/proc/$pid/exe" 2>/dev/null || echo unknown)"
        user="$(ps -o user= -p "$pid" 2>/dev/null | tr -d ' ')"
        out "  pid $pid (user=${user:-?}) exe=$exe"
        add "INFO:snmpd running (pid $pid, user $user) - apply firewall + SET restrictions"
    done
else
    out "  none running"
fi
hr

# --- 4. Config: extend entries, communities, agentaddress ------------------
CONF_FILES=(/etc/snmp/snmpd.conf /usr/local/etc/snmp/snmpd.conf /etc/snmp/snmpd.conf.d/*.conf)
for f in "${CONF_FILES[@]}"; do
    [ -f "$f" ] || continue
    if [ ! -r "$f" ]; then
        out "Config: $f"
        out "  not readable as $(id -un) - re-run with sudo to inspect it"
        add "WARN:$f exists but is not readable by $(id -un) - could not be inspected, re-run with sudo"
        continue
    fi
    out "Config: $f"
    if grep -qE '^[[:space:]]*extend[[:space:]]' "$f" 2>/dev/null; then
        add "HIGH:$f defines 'extend' entries - these are directly executable via EXTEND-MIB nsExtendConfigTable SET"
        out "  extend entries   : FOUND (attack surface: NET-SNMP-EXTEND-MIB)"
    fi
    if grep -qE '^[[:space:]]*(rwcommunity|rwuser|createUser.*rw)' "$f" 2>/dev/null; then
        add "WARN:$f grants read-write SNMP access"
        out "  rw access        : FOUND"
    fi
    grep -qE '^[[:space:]]*rocommunity' "$f" 2>/dev/null && out "  rocommunity      : FOUND"
    addrline="$(grep -E '^[[:space:]]*agentaddress' "$f" 2>/dev/null | head -1)"
    if [ -n "$addrline" ]; then
        out "  agentaddress     : $addrline"
        # Wildcards that mean "every interface": 0.0.0.0, ::, [::], or an
        # address-only form (udp:161 / 161) which binds to the default (all).
        if addr_is_all_interfaces "$addrline"; then
            add "WARN:$f binds agentaddress to all interfaces (line: $addrline)"
        fi
    else
        add "WARN:$f has no agentaddress line - default may be 127.0.0.1, verify with ss below"
    fi
    hr
done

# --- 5. Listening sockets on 161/162 ---------------------------------------
out "Listening on UDP 161/162:"
if command -v ss >/dev/null 2>&1; then
    l="$(ss -lunp 2>/dev/null | grep -E ':(161|162)\b' || true)"
else
    l="$(netstat -lunp 2>/dev/null | grep -E ':(161|162)\b' || true)"
fi
if [ -n "$l" ]; then
    echo "$l" | while IFS= read -r line; do out "  $line"; done
    echo "$l" | grep -qE '0\.0\.0\.0:161|\[::\]:161|\*:161' \
        && add "CRITICAL:snmpd is LISTENING on all interfaces UDP/161 - untrusted networks can reach it"
else
    out "  none"
fi
hr

# --- Verdict ---------------------------------------------------------------
if [ "$JSON" = 1 ]; then
    printf '{\n  "cve": "CVE-2026-151973",\n  "host": "%s",\n  "timestamp": "%s",\n  "findings": [\n' \
        "$(hostname 2>/dev/null)" "$(date -Is 2>/dev/null)"
    first=1
    for f in "${FINDINGS[@]-}"; do
        [ -z "$f" ] && continue
        [ $first = 1 ] || printf ',\n'
        first=0
        printf '    "%s"' "$(echo "$f" | sed 's/"/\\"/g')"
    done
    printf '\n  ]\n}\n'
else
    out "== Verdict =="
    if [ ${#FINDINGS[@]} -eq 0 ]; then
        out "NO FINDINGS from this read-only check."
    else
        n_crit=0; n_high=0; n_warn=0
        for f in "${FINDINGS[@]}"; do
            case "$f" in CRITICAL*) n_crit=$((n_crit+1));; HIGH*) n_high=$((n_high+1));; WARN*) n_warn=$((n_warn+1));; esac
            out "  [$f]"
        done
        out ""
        out "CRITICAL=$n_crit HIGH=$n_high WARN=$n_warn INFO=see list above"
        if [ $n_crit -gt 0 ]; then
            out "VERDICT: LIKELY EXPOSED - act now (see mitigate.sh --help; it is dry-run by default)."
        else
            out "VERDICT: no critical exposure detected by this read-only check. Re-run after package changes."
        fi
    fi
fi
exit 0
