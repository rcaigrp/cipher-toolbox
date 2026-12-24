#!/usr/bin/env bash
# mitigate.sh — hardening / workaround steps for the Letta legacy compose.yaml
# exposure cluster (CVE-2026-150649 / CVE-2026-77936 / CVE-2026-77937 / CVE-2026-77938).
#
# DRY-RUN BY DEFAULT: prints every change it WOULD make and touches nothing.
# Pass --apply to actually make the changes.
#
# Changes implemented (from vendor guidance + NVD references):
#   1. Unpublish Postgres 5432 and Letta API 8283 from the host (rewrite compose
#      port mappings to loopback-only binds).
#   2. Set LETTA_SERVER_SECURE=true (enables the auth middleware that
#      CVE-2026-77936 shows is off by default).
#   3. Replace default letta/letta Postgres credentials with generated values
#      (written to a 0600 file; you must then update LETTA_PG_URI / restart).
#   4. Stop the legacy container(s) so the changes take effect.
#   5. Print the secret-rotation checklist (cannot be automated safely).
#
# NOTE: the legacy server is EOL (2026-12-08). These steps reduce exposure but
# are NOT a substitute for migrating to the new hardened app-server image.

set -u

APPLY=0
case "${1:-}" in
    --apply) APPLY=1 ;;
    -h|--help)
        cat <<'EOF'
mitigate.sh — hardening steps for the Letta legacy compose.yaml exposure cluster
(CVE-2026-150649 / CVE-2026-77936 / CVE-2026-77937 / CVE-2026-77938).

Usage: mitigate.sh [--apply|--help]

  (no args)  DRY RUN (default): print every change it WOULD make, change nothing.
  --apply    actually make the changes (backups .bak.* are written first).
  --help     show this help and exit.

What it does:
  1. Unpublish Postgres 5432 and Letta API 8283 (rewrite port bindings to
     127.0.0.1, keeping the container port so the services still work).
  2. Set LETTA_SERVER_SECURE=true in each service's environment: block
     (enables the auth middleware CVE-2026-77936 shows is off by default).
  3. Replace default letta/letta Postgres credentials with generated values
     (new creds written to rotated-credentials.txt, mode 600).
  4. Stop the legacy container(s) so the changes take effect.
  5. Print the secret-rotation checklist (cannot be automated safely).

It scans $HOME, /opt, /srv and /etc/letta for compose.yaml/docker-compose.y*ml
and .env files mentioning letta or POSTGRES_USER/PASSWORD.

NOTE: the legacy server is EOL (2026-12-08). These steps reduce exposure but are
NOT a substitute for migrating to the new hardened app-server image.
EOF
        exit 0 ;;
esac

KITDIR="$(cd "$(dirname "$0")" && pwd)"
HELPER="$KITDIR/compose_py_helper.py"
COMPOSE_FILES=()
ENV_FILES=()
CHANGED=0

log()  { printf '%s %s\n' "[$1]" "$2"; }
would(){ printf '  WOULD: %s\n' "$1"; }
did()  { printf '  DONE:  %s\n' "$1"; }

# ---------------------------------------------------------------- discover
echo "== Discovering Letta compose/env files =="
for base in "$HOME" /opt /srv /etc/letta; do
    [[ -d "$base" ]] || continue
    while IFS= read -r -d '' f; do
        case "$f" in
            */.venv/*|*/node_modules/*|*/kits/*|*/.git/*) continue ;;
        esac
        case "$(basename "$f")" in
            compose.yaml|compose.yml|docker-compose.yaml|docker-compose.yml)
                if grep -qiE 'letta|letta_db' "$f" 2>/dev/null; then
                    COMPOSE_FILES+=("$f"); log FOUND "compose file: $f"
                fi ;;
            *.env|.env*)
                if grep -qiE 'POSTGRES_(USER|PASSWORD)|LETTA_' "$f" 2>/dev/null; then
                    ENV_FILES+=("$f"); log FOUND "env file: $f"
                fi ;;
        esac
    done < <(find "$base" -maxdepth 6 -type f \( -name 'compose.yaml' -o -name 'compose.yml' \
             -o -name 'docker-compose.yaml' -o -name 'docker-compose.yml' -o -name '.env' -o -name '*.env' \) -print0 2>/dev/null)
done
[[ ${#COMPOSE_FILES[@]} -eq 0 && ${#ENV_FILES[@]} -eq 0 ]] && log INFO "No Letta compose/env files found; nothing to harden on disk."

# 1) unpublish risky ports -------------------------------------------------
echo
echo "== Step 1: unpublish Postgres 5432 / Letta API 8283 from the host =="
for f in "${COMPOSE_FILES[@]}"; do
    if grep -qE '5432|8283' "$f"; then
        if [[ $APPLY -eq 1 ]]; then
            cp "$f" "$f.bak.$(date +%s)"
            python3 "$HELPER" "$f" bind-localhost >/dev/null
            did "rewrote published 5432/8283 bindings to 127.0.0.1 in $f (backup kept)"
            CHANGED=$((CHANGED+1))
        else
            would "rewrite published 5432/8283 bindings to 127.0.0.1 in $f"
        fi
    fi
done

# 2) enforce auth middleware ----------------------------------------------
echo
echo "== Step 2: set LETTA_SERVER_SECURE=true (enables auth middleware) =="
for f in "${COMPOSE_FILES[@]}" "${ENV_FILES[@]}"; do
    if ! grep -qE '^[^#]*LETTA_SERVER_SECURE' "$f"; then
        if [[ $APPLY -eq 1 ]]; then
            cp "$f" "$f.bak.$(date +%s)"
            case "$f" in
                *.env|*.ENV)
                    printf '\n# added by mitigate.sh (CVE-2026-77936 hardening)\nLETTA_SERVER_SECURE=true\n' >> "$f" ;;
                *)
                    python3 "$HELPER" "$f" set-secure >/dev/null ;;
            esac
            did "set LETTA_SERVER_SECURE=true in $f"
            CHANGED=$((CHANGED+1))
        else
            would "set LETTA_SERVER_SECURE=true in $f"
        fi
    else
        log OK "$f already sets LETTA_SERVER_SECURE"
    fi
done

# 3) replace default credentials ------------------------------------------
echo
echo "== Step 3: replace default letta/letta Postgres credentials =="
GEN_USER="letta_app_$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
GEN_PASS="$(head -c15 /dev/urandom | od -An -tx1 | tr -d ' \n')"  # 30 hex chars: stays [0-9a-f], safe in sed/regex replacements
CRED_FILE="$KITDIR/rotated-credentials.txt"
for f in "${COMPOSE_FILES[@]}" "${ENV_FILES[@]}"; do
    if grep -qiE 'POSTGRES_(USER|PASSWORD).{0,4}letta' "$f"; then
        if [[ $APPLY -eq 1 ]]; then
            cp "$f" "$f.bak.$(date +%s)"
            case "$f" in
                *.env|*.ENV)
                    sed -i -E "s#(POSTGRES_USER=)letta#\1$GEN_USER#; s#(POSTGRES_PASSWORD=)letta#\1$GEN_PASS#" "$f"
                    sed -i -E "s#postgresql://letta:letta@#postgresql://$GEN_USER:$GEN_PASS@#g" "$f" ;;
                *)
                    python3 "$HELPER" "$f" rotate-creds "$GEN_USER" "$GEN_PASS" >/dev/null ;;
            esac
            umask 077
            printf 'letta_db rotated credentials (generated by mitigate.sh on %s)\nPOSTGRES_USER=%s\nPOSTGRES_PASSWORD=%s\nNOTE: update LETTA_PG_URI / POSTGRES_URI in your server config to match, then restart.\n' \
                "$(date -Is)" "$GEN_USER" "$GEN_PASS" > "$CRED_FILE"
            chmod 600 "$CRED_FILE"
            did "replaced default creds in $f; new creds in $CRED_FILE (mode 600)"
            CHANGED=$((CHANGED+1))
        else
            would "replace default letta creds in $f with generated values (stored in $CRED_FILE, mode 600)"
        fi
    fi
done
[[ $APPLY -eq 0 ]] && log INFO "Dry-run: no credentials were generated or written."

# 4) stop legacy containers -------------------------------------------------
echo
echo "== Step 4: stop legacy letta/letta containers =="
if command -v docker >/dev/null 2>&1; then
    LEGACY_IDS=$(docker ps -q --filter "ancestor=letta/letta" 2>/dev/null || true)
    if [[ -n "$LEGACY_IDS" ]]; then
        if [[ $APPLY -eq 1 ]]; then
            # shellcheck disable=SC2086
            docker stop $LEGACY_IDS >/dev/null && did "stopped legacy containers: $LEGACY_IDS"
            CHANGED=$((CHANGED+1))
        else
            would "docker stop the legacy containers: $LEGACY_IDS"
        fi
    else
        log OK "No running legacy letta/letta containers found."
    fi
else
    log INFO "Docker not installed; skipping container step."
fi

# 5) rotation checklist ----------------------------------------------------
echo
echo "== Step 5: secret rotation checklist (manual — always required) =="
cat <<'EOF'
  [ ] Rotate LETTA_PG_URI / all Postgres passwords the server stored.
  [ ] Rotate OPENAI_API_KEY (and any other LLM provider keys) in the server env.
  [ ] Rotate/invalidate all org and user API tokens issued by the server.
  [ ] Treat all tenant data (agents, messages, secrets) as read by an attacker:
      audit for tampering and notify affected tenants per your policy.
  [ ] MIGRATE to the new hardened app-server image — the legacy letta/letta
      server repo and image are EOL as of 2026-12-08 and will NOT be patched.
      Hardening steps above only reduce exposure of the legacy stack.
EOF

echo
if [[ $APPLY -eq 1 ]]; then
    echo "== APPLIED: $CHANGED change(s) made. Backups kept as *.bak.* next to each file. =="
else
    echo "== DRY-RUN complete: nothing was changed. Re-run with --apply to make these changes. =="
fi
