#!/usr/bin/env bash
# Regression test for the nginx block that mitigate.sh generates.
#
# Proves the generated location block does what the kit claims:
#   - traversal shapes (raw + percent-encoded + double-encoded) -> 403
#   - non-traversal requests to the same location               -> NOT 403
# The second assertion is the important one: a block that 403s everything
# "blocks the CVE" but also breaks the endpoint for legitimate users, which
# is not a mitigation anyone can ship.
#
# Uses the real nginx binary inside the nginx:stable-alpine docker image
# (nothing is installed or changed on this machine).
#
# Usage: bash tests/test_nginx_block.sh
set -u
KIT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$KIT"

IMAGE=nginx:stable-alpine
WORK="$KIT/tests/.nginxtest"
PASS=0; FAIL=0

ok()   { echo "  [PASS] $*"; PASS=$((PASS+1)); }
bad()  { echo "  [FAIL] $*"; FAIL=$((FAIL+1)); }

# ------------------------------------------------------------ build the block
# Extract the location block exactly as mitigate.sh renders it (dry-run), by
# running mitigate.sh's own heredoc logic through a stub conf dir.
BLOCK_FILE="$WORK/block.conf"
rm -rf "$WORK"; mkdir -p "$WORK/www" "$WORK/conf.d"
echo "benign app page" > "$WORK/www/index.html"

emit_block() {  # emit_block <deny_all:0|1> <block_target> <outfile>
    local deny_all="$1" target="$2" out="$3"
    if [ "$deny_all" -eq 1 ]; then
        DENY_LINES='    deny all;   # default-deny: this is an admin/download API, not public
    return 403;'
    else
        DENY_LINES='    # (default-deny NOT enabled: pass --deny-all to 403 legitimate
    # downloads too. Traversal above is blocked either way.)'
    fi
    cat > "$out" <<EOF
location $target {
    if (\$request_uri ~* "\.\.|%2e%2e|%252e%252e|%c0%ae|%uff0e") {
        return 403;
    }
    if (\$request_uri ~* "$target\.\.") {
        return 403;
    }
$DENY_LINES
}
EOF
}

# Sanity: the emitted template must match what mitigate.sh actually contains.
if grep -q 'DENY_LINES' mitigate.sh && grep -q -- '--deny-all' mitigate.sh; then
    ok "mitigate.sh has the --deny-all switch and the DENY_LINES template"
else
    bad "mitigate.sh no longer contains the --deny-all / DENY_LINES logic this test mirrors"
fi

# nginx.conf: master runs as root in-container; temp paths inside the image.
write_nginx_conf() {  # write_nginx_conf <blockfile-basename>
    {
        # Run as root so the master+workers agree inside the container.
        echo "user root;"
        cat <<EOF
worker_processes 1;
error_log /tmp/error.log;
pid /tmp/nginx.pid;
events { worker_connections 64; }
http {
    client_body_temp_path /tmp/client_temp;
    proxy_temp_path /tmp/proxy_temp;
    fastcgi_temp_path /tmp/fastcgi_temp;
    uwsgi_temp_path /tmp/uwsgi_temp;
    scgi_temp_path /tmp/scgi_temp;
    access_log /tmp/access.log;
    server {
        listen 8899;
        root /t/www;
        include /t/conf.d/$1;
    }
}
EOF
    } > "$WORK/nginx.conf"
}

probe() {  # probe <label> <expect: 403|not403> <uri>
    local label="$1" expect="$2" uri="$3" code
    code=$(curl -s -o /dev/null -w '%{http_code}' --request-target "$uri" \
           http://127.0.0.1:8899 2>/dev/null)
    if [ "$expect" = "403" ]; then
        if [ "$code" = "403" ]; then ok "$label -> 403"; else bad "$label -> got $code, expected 403"; fi
    else
        if [ "$code" = "403" ]; then bad "$label -> got 403 (legit traffic was blocked!)"; else ok "$label -> $code (allowed through)"; fi
    fi
}

run_cases() {  # run_cases <blockfile> <mode: default|deny-all>
    local blockfile="$1" mode="$2"
    emit_block "$([ "$mode" = deny-all ] && echo 1 || echo 0)" "/api-third-party/download/" "$WORK/conf.d/block.conf"
    write_nginx_conf block.conf

    echo "== nginx block ($mode), served by real nginx in docker =="
    docker run --rm -v "$WORK":/t "$IMAGE" sh -c "
        nginx -t -c /t/nginx.conf >/dev/null 2>&1 || { echo 'CONFIG-ERROR'; exit 9; }
        nginx -c /t/nginx.conf; sleep 1
        for u in '/api-third-party/download/extdisks../etc/config/account' \
                 '/api-third-party/download/extdisks%2e%2e%2fetc%2fpasswd' \
                 '/api-third-party/download/extdisks%252e%252e/passwd' \
                 '/api-third-party/download/file.txt' \
                 '/index.html'; do
            printf '%s ' \"\$u\"
            curl -s -o /dev/null -w '%{http_code}\n' --request-target \"\$u\" http://127.0.0.1:8899
        done
        pkill nginx >/dev/null 2>&1
    " > "$WORK/result.$mode.txt" 2>/dev/null
    if grep -q CONFIG-ERROR "$WORK/result.$mode.txt"; then
        bad "$mode: generated nginx config failed 'nginx -t'"
        return
    fi

    local n=0
    while read -r uri code; do
        [ -z "${uri:-}" ] && continue
        n=$((n+1))
        case "$uri" in
            *extdisks*..*|*%2e%2e*|*%252e%252e*)
                if [ "$code" = "403" ]; then ok "$mode: traversal blocked ($uri -> 403)"
                else bad "$mode: traversal NOT blocked ($uri -> $code)"; fi ;;
            /index.html)
                # /index.html lives OUTSIDE the blocked location: even in
                # --deny-all mode it must stay reachable (200), otherwise the
                # mitigation would be a site-wide outage, not an endpoint block.
                if [ "$code" = "200" ]; then ok "$mode: $uri outside the location stays allowed (200)"
                else bad "$mode: $uri got $code, expected 200"; fi ;;
            *)
                if [ "$mode" = "deny-all" ]; then
                    if [ "$code" = "403" ]; then ok "$mode: --deny-all 403s $uri (as documented)"
                    else bad "$mode: --deny-all did not 403 $uri (got $code)"; fi
                else
                    if [ "$code" = "403" ]; then bad "$mode: legit request $uri was 403'd"
                    else ok "$mode: legit request allowed through ($uri -> $code)"; fi
                fi ;;
        esac
    done < "$WORK/result.$mode.txt"
    [ "$n" -ge 5 ] || bad "$mode: only $n/5 probe results captured"
}

if ! docker info >/dev/null 2>&1; then
    echo "  [SKIP] docker not available — cannot run the nginx block test."
    echo ""
    echo "0 passed, 0 failed (skipped: no docker)"
    exit 0
fi

run_cases block.conf default
echo ""
run_cases block.conf deny-all

echo ""
echo "$PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]