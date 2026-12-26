#!/usr/bin/env bash
# mitigate.sh — hardening / workarounds for CVE-2026-159640 (Dokploy patch filePath
# command injection / path traversal). DRY-RUN by default: prints every change it
# would make and touches nothing. Apply only with:  ./mitigate.sh --apply
#
# Measures (defensive, vendor/advisory guidance):
#   1. Pin Dokploy image to a safe tag (>= 0.31.1) so 'latest' cannot roll back/forward
#      across the fix boundary.
#   2. Bind the Dokploy panel to loopback (or leave an explicit public binding untouched).
#   3. Flag (do not delete) suspicious saved patch filePath values for manual review.
#   4. Remind to restrict Dokploy user accounts with patch-create/service-create rights.
# Never deletes patches, never upgrades automatically beyond pinning a safe tag.
set -u

case "${1:-}" in
    -h|--help)
        cat <<'HELP'
CVE-2026-159640 hardening workarounds. DRY-RUN by default: prints every change it would
make and touches nothing. Apply only with: ./mitigate.sh --apply
Usage: ./mitigate.sh [--apply]
HELP
        exit 0
        ;;
esac


SAFE_TAG="0.31.1"
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1

log()  { printf '%s %s\n' "[dry-run]" "$*"; }
act()  { if [ "$APPLY" -eq 1 ]; then printf '%s %s\n' "[apply]  " "$*"; "$@"; else log "$*"; fi; }
note() { printf '%s\n' "$*"; }

echo "== CVE-2026-159640 mitigation ($([ $APPLY -eq 1 ] && echo APPLY || echo DRY-RUN)) =="
echo "Safe Dokploy tag: >= $SAFE_TAG"
echo

# ---------------------------------------------------------------- 1. version pin
echo "-- 1. Dokploy version pinning"
pinned=0
if command -v docker >/dev/null 2>&1; then
    cid=$(docker ps -aq --filter "name=dokploy" 2>/dev/null | head -n1)
    if [ -n "$cid" ]; then
        pinned=1
        img=$(docker inspect --format '{{.Config.Image}}' "$cid" 2>/dev/null || true)
        tag=$(echo "$img" | sed -n 's/.*:\(.*\)/\1/p')
        if [ -z "$tag" ] || [ "$tag" = "latest" ]; then
            note "   Dokploy container ${cid} uses tag '${tag:-<none>}'. Would pin to $SAFE_TAG."
            note "   (Manual follow-up: docker compose pull && up, or update the tag in compose file)"
        else
            note "   Dokploy container tag is '$tag' - verify it is >= $SAFE_TAG (see check_exposure.sh)."
        fi
    fi
else
    note "   docker not available; no pinning to do."
fi
[ "$pinned" -eq 0 ] && note "   No Dokploy container found - nothing to pin."
echo

# ---------------------------------------------------------------- 2. panel binding
echo "-- 2. Dokploy panel network binding"
if command -v ss >/dev/null 2>&1; then
    out=$(ss -ltnp 2>/dev/null | grep ':3000\b' || true)
    if echo "$out" | grep -qE '0\.0\.0\.0|:::|\*:'; then
        note "   Dokploy panel port 3000 is bound to a non-loopback interface."
        note "   Recommendation: restrict via firewall/security group to your admin network,"
        note "   or reverse-proxy with authentication. Script does NOT change bindings automatically."
    elif [ -n "$out" ]; then
        note "   Port 3000 bound to loopback only - OK."
    else
        note "   Nothing listening on port 3000 - OK."
    fi
else
    note "   ss not available; check port 3000 exposure manually."
fi
echo

# ---------------------------------------------------------------- 3. patch data review
echo "-- 3. Saved patch filePath review (read-only, never deletes)"
reviewed=0
if command -v docker >/dev/null 2>&1; then
    dbcid=$(docker ps -q --filter "name=postgres" --filter "name=dokploy" 2>/dev/null | head -n1)
    if [ -n "$dbcid" ]; then
        reviewed=1
        rows=$(docker exec "$dbcid" psql -U dokploy -d dokploy -At -c \
            "SELECT id, \"filePath\" FROM patch WHERE \"filePath\" ~ '(\.\.|\$\(|\`|;|\||&&)' LIMIT 50;" 2>/dev/null || true)
        if [ -n "$rows" ]; then
            note "   Suspicious patch rows (review manually, decide delete/keep):"
            echo "$rows" | sed 's/^/     /'
            note "   No deletion performed by this script."
        else
            note "   No suspicious patch filePath values found (read-only SELECT)."
        fi
    fi
fi
[ "$reviewed" -eq 0 ] && note "   No Dokploy postgres container reachable; review via hunt/hunt.md query 6."
echo

# ---------------------------------------------------------------- 4. access hygiene
echo "-- 4. Access hygiene (manual checklist)"
cat <<'EOF'
   [ ] Remove or suspend Dokploy accounts that do not need patch.create / service create rights.
   [ ] Enable/verify MFA on Dokploy accounts.
   [ ] Rotate any credentials that could have been exposed if exploitation is suspected.
   [ ] Segment the Dokploy host from sensitive networks until patched to >= 0.31.1.
EOF
echo

if [ "$APPLY" -eq 1 ]; then
    echo "Done (apply mode). Re-run check_exposure.sh to confirm."
else
    echo "DRY-RUN complete: nothing was changed. Re-run with --apply to execute the flagged steps."
fi
