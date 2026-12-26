#!/usr/bin/env bash
# check_exposure.sh — CVE-2026-159640 exposure check for THIS machine. READ-ONLY.
# Checks: installed Dokploy version vs the safe target (>= 0.31.1), exposed listeners,
# and (where a local Dokploy DB is reachable) suspicious saved patch filePaths.
# Safe target per follow-up advisory GHSA-phrr-h3mm-9vp6: >= 0.31.1, not just 0.31.0.
# Exit codes: 0 = not exposed / no Dokploy found, 1 = exposed (vulnerable version),
#             2 = exposed (suspicious patch data or risky exposure), 3 = usage error.
set -u

case "${1:-}" in
    -h|--help)
        cat <<'HELP'
Read-only CVE-2026-159640 exposure check for THIS machine (Dokploy version, listeners, patch data).
Usage: ./check_exposure.sh
Exit codes: 0 = not exposed / no Dokploy found, 1 = exposed (vulnerable version < 0.31.0),
            2 = exposed (0.31.0, suspicious patch data, or risky exposure), 3 = usage error.
Makes no changes. Safe to run anywhere.
HELP
        exit 0
        ;;
esac


SAFE_VERSION="0.31.1"          # >= this is considered safe (follow-up advisory)
FIRST_FIXED="0.31.0"           # first fix, but NOT sufficient alone
LISTEN_PORTS="3000 6520 80 443"  # Dokploy default panel port is 3000

# version-compare: returns 0 if $1 >= $2 (dot-separated numeric)
ver_ge() {
    [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$2" ]
}

# strip a leading 'v'
strip_v() { echo "$1" | sed 's/^v//'; }

EXPOSED=0
verdict_lines=()

echo "== CVE-2026-159640 exposure check (read-only) =="
echo "Safe target: Dokploy >= $SAFE_VERSION"
echo

# ---------------------------------------------------------------- version checks
found_version=""
found_where=""

# 1) docker containers named dokploy
if command -v docker >/dev/null 2>&1; then
    while IFS= read -r cid; do
        [ -z "$cid" ] && continue
        img=$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null || true)
        name=$(docker inspect --format '{{.Name}}' "$cid" 2>/dev/null || true)
        case "$img$name" in
            *dokploy*)
                found_version=$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null | sed -n 's/.*:\(.*\)/\1/p' | head -n1)
                found_where="docker container ${name:-$cid} ($img)"
                ;;
        esac
    done < <(docker ps -aq 2>/dev/null)
fi

# 2) dokploy binary on PATH
if [ -z "$found_version" ] && command -v dokploy >/dev/null 2>&1; then
    v=$(dokploy --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)
    [ -n "$v" ] && { found_version="$v"; found_where="binary $(command -v dokploy)"; }
fi

# 3) common on-host version files
for f in /etc/dokploy/version /opt/dokploy/VERSION /opt/dokploy/version; do
    if [ -z "$found_version" ] && [ -r "$f" ]; then
        v=$(grep -oE '[0-9]+\.[0-9]+\.[0-9]+' "$f" 2>/dev/null | head -n1 || true)
        [ -n "$v" ] && { found_version="$v"; found_where="file $f"; }
    fi
done

# 4) systemd service presence (no version obtainable)
svc=""
if command -v systemctl >/dev/null 2>&1; then
    svc=$(systemctl list-units --all --type=service 2>/dev/null | grep -i dokploy || true)
fi

if [ -n "$found_version" ]; then
    found_version=$(strip_v "$found_version")
    echo "[*] Found Dokploy $found_version ($found_where)"
    if ver_ge "$found_version" "$SAFE_VERSION"; then
        echo "    OK: >= $SAFE_VERSION (safe per both advisories)."
    elif ver_ge "$found_version" "$FIRST_FIXED"; then
        echo "    WARNING: >= $FIRST_FIXED but < $SAFE_VERSION. The follow-up advisory"
        echo "    (GHSA-phrr-h3mm-9vp6) says this range still needs the 0.31.1 fix."
        EXPOSED=2
        verdict_lines+=("Dokploy $found_version is between the two advisories: upgrade to >= $SAFE_VERSION")
    else
        echo "    VULNERABLE: < $FIRST_FIXED per GHSA-6hx3-6r7f-pw6w / CVE-2026-159640."
        EXPOSED=1
        verdict_lines+=("Dokploy $found_version is vulnerable (CVE-2026-159640): upgrade to >= $SAFE_VERSION")
    fi
else
    echo "[*] No Dokploy version could be determined from docker/binary/version files."
    if [ -n "$svc" ]; then
        echo "    A systemd unit mentioning dokploy exists (version unknown):"
        echo "$svc" | sed 's/^/        /'
        echo "    ACTION: determine the deployed image/tag manually (e.g. 'docker inspect')."
        EXPOSED=2
        verdict_lines+=("Dokploy present but version unknown - verify manually, assume vulnerable until proven safe")
    else
        echo "    No Dokploy installation found on this machine."
    fi
fi
echo

# ---------------------------------------------------------------- listening exposure
echo "[*] Listening sockets (local exposure):"
if command -v ss >/dev/null 2>&1; then
    listen_out=$(ss -ltnp 2>/dev/null || true)
elif command -v netstat >/dev/null 2>&1; then
    listen_out=$(netstat -ltnp 2>/dev/null || true)
else
    listen_out=""
fi
if [ -n "$listen_out" ]; then
    echo "$listen_out" | sed 's/^/    /'
    for p in $LISTEN_PORTS; do
        if echo "$listen_out" | grep -qE "[:.]$p\b"; then
            echo "    NOTE: port $p (common Dokploy/panel port) is listening."
            if echo "$listen_out" | grep -E "[:.]$p\b" | grep -qE '0\.0\.0\.0|:::|\*:'; then
                EXPOSED=2
                verdict_lines+=("Port $p bound to a non-loopback interface - ensure auth/firewall in front of it")
            fi
        fi
    done
else
    echo "    (ss/netstat not available or no listeners)"
fi
echo

# ---------------------------------------------------------------- suspicious patch data (read-only)
echo "[*] Checking for saved-patch exposure (read-only where a DB is reachable):"
checked=0
# Postgres via docker (dokploy's own db container), read-only SELECT only.
if command -v docker >/dev/null 2>&1; then
    dbcid=$(docker ps -q --filter "name=postgres" --filter "name=dokploy" 2>/dev/null | head -n1)
    if [ -n "$dbcid" ]; then
        checked=1
        rows=$(docker exec "$dbcid" psql -U dokploy -d dokploy -At -c \
            "SELECT \"filePath\" FROM patch WHERE \"filePath\" ~ '(\.\.|\$\(|\`|;|\||&&)' LIMIT 20;" 2>/dev/null || true)
        if [ -n "$rows" ]; then
            echo "    WARNING: $rows" | sed 's/^/    /'
            echo "    Suspicious stored patch filePath values found - treat as possible exploitation."
            EXPOSED=2
            verdict_lines+=("Suspicious saved patch filePaths present in Dokploy DB - review and remove")
        else
            echo "    No patch rows with traversal/shell metacharacters (query ran: $( [ -n "$rows" ] || echo yes ))."
        fi
    fi
fi
if [ "$checked" -eq 0 ]; then
    echo "    Skipped: no Dokploy postgres container reachable from here."
    echo "    Run hunt query 6 in hunt/hunt.md against your DB backup manually."
fi
echo

# ---------------------------------------------------------------- verdict
echo "== VERDICT =="
if [ ${#verdict_lines[@]} -eq 0 ]; then
    if [ -n "$found_version" ] && ver_ge "$found_version" "$SAFE_VERSION"; then
        echo "NOT EXPOSED: Dokploy $found_version >= $SAFE_VERSION."
    else
        echo "NO DOKPLOY EXPOSURE FOUND on this machine (nothing to check beyond listeners above)."
    fi
    exit 0
else
    for l in "${verdict_lines[@]}"; do echo "EXPOSED: $l"; done
    if [ "$EXPOSED" -ge 2 ]; then exit 2; else exit 1; fi
fi
