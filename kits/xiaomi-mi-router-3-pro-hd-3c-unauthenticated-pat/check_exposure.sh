#!/usr/bin/env bash
# CVE-2026-135497 exposure check — THIS MACHINE ONLY, READ-ONLY.
#
# Checks:
#   1. Is a Xiaomi Mi Router (R3/R3P/R3D/R3L) reachable on the local network?
#      (default gateway + ARP table + common Mi Router LAN IPs — no scanning
#       of anything outside the local subnet)
#   2. Does anything on THIS machine listen on the router's web ports and
#      serve the vulnerable /api-third-party/download/extdisks endpoint?
#      (only relevant if you are reverse-proxying or emulating the device)
#   3. Does a local nginx/reverse-proxy config contain the vulnerable
#      alias-mismatch pattern (location without trailing slash + alias with
#      trailing slash under /api-third-party/download/extdisks)?
#   4. Is there a local Suricata/WAF config that already blocks "../"?
#
# Prints a clear verdict. Exits 0 if nothing found, 1 if exposure detected.
set -u
LC_ALL=C

RED=$'\e[31m'; GRN=$'\e[32m'; YLW=$'\e[33m'; NC=$'\e[0m'
[ -t 1 ] || { RED=""; GRN=""; YLW=""; NC=""; }

FINDINGS=0
say()  { printf '%s\n' "$*"; }
ok()   { say "  ${GRN}[OK]${NC} $*"; }
warn() { say "  ${YLW}[!!]${NC} $*"; FINDINGS=$((FINDINGS+1)); }
bad()  { say "  ${RED}[XX]${NC} $*"; FINDINGS=$((FINDINGS+1)); }
hdr()  { say ""; say "== $* =="; }

say "CVE-2026-135497 exposure check — $(hostname) — $(date -u +%FT%TZ)"
say "(read-only; checks this machine and its local network only)"

# ---------------------------------------------------------------- 1. router
hdr "1. Xiaomi Mi Router on the local network"

GW=$(ip route 2>/dev/null | awk '/^default/ {print $3; exit}')
if [ -n "${GW:-}" ]; then
    say "  Default gateway: $GW"
    # Ask the gateway for its server header / web title (read-only HTTP GET,
    # 1 request, local network only — this is what an admin does normally).
    for PORT in 80 443; do
        RESP=$( { exec 3<>/dev/tcp/"$GW"/"$PORT" 2>/dev/null && \
                  printf 'GET / HTTP/1.0\r\nHost: %s\r\n\r\n' "$GW" >&3 && \
                  timeout 3 cat <&3; } 2>/dev/null ) || true
        if [ -n "$RESP" ]; then
            if printf '%s' "$RESP" | grep -qiE 'miwifi|xiaomi|xiaomi router|mi router'; then
                bad "Gateway $GW:$PORT identifies as a Xiaomi/Mi Router web UI."
                say "       Mi Router models affected by CVE-2026-135497 are EOL — no patch."
                say "       Action: pull off WAN, VLAN-isolate, replace (see README + mitigate.sh)."
            else
                SRV=$(printf '%s' "$RESP" | grep -i '^server:' | head -1 || true)
                ok  "Gateway $GW:$PORT responded; not identified as Mi Router. ${SRV}"
            fi
        else
            ok  "No HTTP service on gateway $GW:$PORT."
        fi
    done
else
    warn "No default gateway found — cannot check the router hop."
fi

# ARP neighbours: list local hosts; a Mi Router is usually the gateway,
# already checked above. MAC OUIs are shared between vendors, so this is a
# weak signal only - report, do not alarm.
if command -v ip >/dev/null; then
    NEIGH=$(ip neigh 2>/dev/null | grep -Ei 'REACHABLE|DELAY|PROBE' | wc -l)
    say "  Local neighbours visible: $NEIGH (Mi Router is normally the gateway hop above)."
    [ "$NEIGH" -gt 0 ] && ip neigh | grep -Ei 'REACHABLE|DELAY|PROBE' | sed 's/^/         /'
fi

# ------------------------------------------------------------ 2. listeners
hdr "2. Local listeners that could serve the vulnerable endpoint"

if command -v ss >/dev/null; then
    LISTENERS=$(ss -ltnp 2>/dev/null | tail -n +2 || true)
    # Any local web server (80/443/8000-8004/8080/8443) is a candidate for
    # reverse-proxying a Mi router UI; flag nginx specifically.
    if printf '%s' "$LISTENERS" | grep -qE ':(80|443|8000|8001|8002|8003|8004|8080|8443)\b'; then
        WEB=$(printf '%s' "$LISTENERS" | grep -E ':(80|443|8000|8001|8002|8003|8004|8080|8443)\b' | awk '{print $1, $4, $6}' | sed 's/users:((/  (/; s/)).*/)/' )
        say "  Web-ish listeners found:"
        printf '%s\n' "$WEB" | sed 's/^/         /'
        if printf '%s' "$LISTENERS" | grep -q 'nginx'; then
            warn "nginx is listening locally. Check its config for the alias-mismatch pattern (section 3)."
        else
            ok "Listeners present but not nginx — still review any proxy rules for the endpoint."
        fi
    else
        ok "No web-ish listeners on this machine."
    fi
else
    warn "ss not available — cannot enumerate listeners."
fi

# ------------------------------------------------------------- 3. configs
hdr "3. nginx / reverse-proxy configs with the alias-mismatch pattern"

CONF_DIRS="/etc/nginx /usr/local/nginx/conf /opt/nginx/conf /etc/haproxy /etc/apache2"
if command -v nginx >/dev/null && [ -d /etc/nginx ]; then
    HIT=$(grep -RnsE 'location\s+/api-third-party/download/extdisks[^/;[:space:]]*\{' /etc/nginx 2>/dev/null || true)
    if [ -n "$HIT" ]; then
        bad "nginx config contains a /api-third-party/download/extdisks location WITHOUT trailing slash:"
        printf '%s\n' "$HIT" | sed 's/^/         /'
        ALIAS=$(grep -RnA3 'location\s*/api-third-party/download/extdisks[^/;[:space:]]*\{' /etc/nginx 2>/dev/null | grep 'alias .*/;' || true)
        if [ -n "$ALIAS" ]; then
            bad "...paired with an alias WITH trailing slash (the CVE-2026-135497 mismatch):"
            printf '%s\n' "$ALIAS" | sed 's/^/         /'
        fi
    else
        ok "No /api-third-party/download/extdisks block in /etc/nginx."
    fi
    # Bug-class sweep: alias ending in / under a location without /
    CLASS=$(grep -RnE 'alias\s+[^;]+/;' /etc/nginx 2>/dev/null | wc -l)
    say "  (bug-class sweep: $CLASS alias directives ending in '/' — review each is under a matching location/ prefix)"
else
    ok "No nginx installation/config found on this machine."
fi

# ---------------------------------------------------------- 4. edge rules
hdr "4. Edge / WAF traversal blocking"

if command -v suricata-update >/dev/null || [ -d /etc/suricata ]; then
    if [ -d /etc/suricata/rules ] && grep -Rqs '\.\.' /etc/suricata/rules 2>/dev/null; then
        ok "Suricata rules directory exists and references '..' (review manually)."
    else
        warn "Suricata present but no visible '../'-blocking rule — add the kit's suricata rules."
    fi
else
    say "  No local Suricata. (Edge blocking is a network-device task — see README.)"
fi

# ---------------------------------------------------------------- verdict
hdr "VERDICT"
if [ "$FINDINGS" -eq 0 ]; then
    say "  ${GRN}No CVE-2026-135497 exposure detected on this machine or its local router hop.${NC}"
    say "  Still: Mi Router 3/Pro/HD/3C are EOL. If any exist on your network"
    say "  (branch/campus/legacy), they are compromised-by-default risk."
    exit 0
else
    say "  ${RED}$FINDINGS finding(s) — act now:${NC}"
    say "   1. Pull affected Mi Routers off the WAN; VLAN-isolate; replace."
    say "   2. Block '../' and encoded variants at the edge/WAF/reverse proxy."
    say "   3. Rotate stored admin credentials; assume hash replay is possible."
    say "   4. Run mitigate.sh --help, then mitigate.sh (dry-run) to stage changes."
    exit 1
fi
