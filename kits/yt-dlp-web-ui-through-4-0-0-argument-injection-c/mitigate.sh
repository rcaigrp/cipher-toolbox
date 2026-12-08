#!/usr/bin/env bash
# CVE-2026-147524 — yt-dlp-web-ui argument injection (<= 4.0.0)
# Hardening / workaround steps. DRY-RUN by default: prints every step and changes
# nothing. Only --apply makes changes, and only on THIS machine.
#
# Usage:
#   ./mitigate.sh            # dry run (default)
#   ./mitigate.sh --apply    # apply the steps it printed
#   ./mitigate.sh --help
set -u

APPLY=0
case "${1:-}" in
  --apply) APPLY=1 ;;
  --help|-h)
    sed -n '2,12p' "$0"
    exit 0 ;;
  "") ;;
  *) echo "unknown option: $1 (use --apply or --help)" >&2; exit 2 ;;
esac

MODE="DRY-RUN"
[ "$APPLY" = 1 ] && MODE="APPLY"

say()  { printf '[%s] %s\n' "$MODE" "$*"; }
run()  { # run <command...> : print in dry-run, execute with --apply
  if [ "$APPLY" = 1 ]; then
    printf '[APPLY] running: %s\n' "$*"
    "$@"
  else
    printf '[DRY-RUN] would run: %s\n' "$*"
  fi
}

APP="yt-dlp-web-ui"
ENDPOINT="/api/v1/execPlaylist"

printf '=== CVE-2026-147524 mitigation — %s ===\n\n' "$MODE"

# ---------------------------------------------------------------- step 0
say "Step 0: Inventory. Find every host running $APP and its version."
say "        Run check_exposure.sh on each host. Do NOT scan networks you are not"
say "        authorised to scan."

# ---------------------------------------------------------------- step 1
say "Step 1: If the service is not needed, stop and disable it (recommended first action)."
say "        The endpoint is unauthenticated in affected versions, so the safest"
say "        state is: service not running."
run systemctl stop "$APP" 2>/dev/null || say "        (no systemd unit named $APP on this host)"
run systemctl disable "$APP" 2>/dev/null || true

# ---------------------------------------------------------------- step 2
say "Step 2: If you must keep it running, stop exposing the API to untrusted networks."
say "        Bind the service to loopback only, or put it behind authenticated"
say "        reverse-proxy auth (basic auth / mTLS / SSO) so /api/v1/execPlaylist"
say "        is never reachable unauthenticated."
say "        Example nginx location block (apply in your own proxy config, review first):"
cat <<'EOF'
        location /api/v1/execPlaylist {
            allow 10.0.0.0/8;        # your management range only
            allow 127.0.0.1;
            deny all;
            auth_basic "restricted";
            auth_basic_user_file /etc/nginx/.htpasswd;
            proxy_pass http://127.0.0.1:8080;
        }
EOF

# ---------------------------------------------------------------- step 3
say "Step 3: Host firewall: block untrusted inbound to the service port."
say "        (Example only — adjust the port and your management CIDR. Not applied"
say "        automatically; review before you run it.)"
say "        iptables -A INPUT -p tcp --dport 8080 -s <mgmt-cidr> -j ACCEPT"
say "        iptables -A INPUT -p tcp --dport 8080 -j DROP"

# ---------------------------------------------------------------- step 4
say "Step 4: Least privilege. Run the service as a dedicated unprivileged user with"
say "        no write access outside its download directory, and no sudo."
say "        The injection executes as the server user, so a confined user limits"
say "        the blast radius."

# ---------------------------------------------------------------- step 5
say "Step 5: Deploy the detection rules from rules/ (Sigma, YARA, Suricata) and the"
say "        hunt queries in hunt.md. Alert on any unauthenticated POST to $ENDPOINT."

# ---------------------------------------------------------------- step 6
say "Step 6: Track the vendor. No fixed release is confirmed in the material we have;"
say "        the repository was reported archived/read-only on 2026-10-06, which"
say "        suggests no patch is coming. If no fix appears, replace the service."

if [ "$APPLY" = 0 ]; then
  printf '\n[%s] No changes were made. Review the steps above, then re-run with --apply.\n' "$MODE"
  exit 0
fi

printf '\n[APPLY] Applying local host-side steps only (no remote changes, no scanning).\n'
printf '[APPLY] Steps 1-6 above are the plan; the automated part is step 1 (stop the service if present).\n'
exit 0
