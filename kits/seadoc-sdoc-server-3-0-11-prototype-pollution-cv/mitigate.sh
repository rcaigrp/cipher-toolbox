#!/usr/bin/env bash
# mitigate.sh — hardening / workaround steps for CVE-2026-157897
# (SeaDoc sdoc-server prototype pollution, through 3.0.11 / 2.0.15).
#
# DRY-RUN BY DEFAULT: prints every change it WOULD make. Only with --apply
# does it write proposed artifacts into mitigate-output/ inside this kit
# folder (never live configs, never restarts services, never touches a DB).
#
# Usage:
#   ./mitigate.sh            # dry-run (default)
#   ./mitigate.sh --apply    # write proposed artifacts to mitigate-output/
#
# Risk ranking (from the investigation):
#   1. Edit-enabled share links  -> close manually in Seafile admin/API (script prints steps)
#   2. Reverse-proxy body inspection for __proto__/constructor/prototype on the
#      socket.io endpoint (script writes an nginx/njs snippet proposal)
#   3. Least-privilege MySQL account for sdoc-server (script writes guidance SQL)
#   4. Run from a build of main (aecce13) after YOUR OWN testing — no fixed tag exists
#   5. Segment sdoc-server off the Seahub host / no-shell container (script prints steps)

set -u
KITDIR="$(cd "$(dirname "$0")" && pwd)"
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1
if [ "$APPLY" -eq 0 ] && [ -n "${1:-}" ]; then
  echo "Usage: $0 [--apply]   (no flag = dry-run, --apply writes proposed artifacts only)" >&2
  exit 3
fi

say()  { printf '%s\n' "$*"; }
step() { printf '\n=== %s ===\n' "$*"; }

OUT="$KITDIR/mitigate-output"
if [ "$APPLY" -eq 1 ]; then
  mkdir -p "$OUT"
fi

echo "CVE-2026-157897 mitigation — $(hostname) — $(date -u '+%F %T UTC')"
[ "$APPLY" -eq 0 ] && echo "MODE: DRY-RUN (no changes will be made; re-run with --apply to write proposals)" || echo "MODE: APPLY (writing proposed artifacts to $OUT only — no live config is modified)"

# ---------------------------------------------------------------- 1
step "1. Close edit-enabled share links (MANUAL — highest priority)"
cat <<'EOF'
This is the unauthenticated-ish entry point named in the CVE record: a share-link
holder with edit permission already reaches applyOperations().

DO THIS NOW in Seafile admin / API (this kit never touches your Seafile):
  - Admin page: turn OFF or time-box every share link with edit permission on
    SeaDoc libraries. Restrict edit-share creation to trusted roles.
  - API equivalent (Seafile server API, run by an admin with your own token):
      GET  /api2/repos/?type=...            -> list libraries and shares
      GET  /api2/share-link/<token>/        -> inspect a share link
      DELETE /api2/repos/<repo-id>/share-link/<token>/   -> remove an edit share
    (Consult your Seafile version's API docs; do not run unknown scripts.)
  - Until patched, treat every existing edit share link as a potential
    exploit delivery channel and audit who holds them.
EOF
if [ "$APPLY" -eq 1 ]; then
  printf '%s\n' "MANUAL STEP — nothing to write. See steps above." > "$OUT/01_manual_share_link_steps.txt"
  say "[apply] wrote $OUT/01_manual_share_link_steps.txt (reminder file only)"
else
  say "[dry-run] would write a reminder file; share-link closure itself is a manual Seafile admin action."
fi

# ---------------------------------------------------------------- 2
step "2. Reverse-proxy body inspection for the socket.io endpoint"
if [ "$APPLY" -eq 1 ]; then
  cat > "$OUT/02_nginx_body_inspection.conf" <<'EOF'
# PROPOSED (not applied to any live config): nginx request-body inspection in
# front of sdoc-server. Blocks the whole CWE-1321 class (any polluted path
# reaching update-document), not just this CVE.
# NOTE: socket.io WebSocket upgrades are NOT covered by body inspection; the
# real fix is running sdoc-server from a build of main (aecce13) after testing.
# Long-polling and the HTTP write paths are covered.

# In the server/location block that proxies to sdoc-server:
#
#   # Block pollution markers anywhere in the request URI (long-polling payloads)
#   if ($request_uri ~* "(__proto__|constructor|prototype)") {
#       return 403;
#   }
#
#   # Block pollution markers in the request body for the socket.io endpoint
#   # (requires njs: apt install nginx-module-njs / libnginx-mod-njs, then
#   #  load_module ngx_http_js_module.so in the main context)
#   js_set $sdoc_body_ok 'sdoc_body_ok';
#   # (njs function inspects r.requestText for __proto__ / constructor /
#   #  prototype / "path":[0," and returns 0 or 1)
#
# Simpler no-njs alternative: put the Suricata rules from this kit
# (detection/suricata/sdoc_proto_pollution.rules) inline on the wire, and
# rely on host-side Sigma/YARA detection for WebSocket traffic.
EOF
  say "[apply] wrote $OUT/02_nginx_body_inspection.conf (proposal only — review before use)"
else
  say "[dry-run] would write $OUT/02_nginx_body_inspection.conf — an nginx/njs proposal blocking"
  say "          __proto__/constructor/prototype and non-integer path markers in front of"
  say "          sdoc-server's socket.io endpoint. (No live config is edited either way.)"
fi

# ---------------------------------------------------------------- 3
step "3. Least-privilege MySQL account for sdoc-server"
if [ "$APPLY" -eq 1 ]; then
  cat > "$OUT/03_mysql_least_privilege.sql" <<'EOF'
-- PROPOSED (review; run by your DBA with your own credentials — this kit never connects):
-- The CVE chain ends in SQL injection via the MySQL layer, so the sdoc-server
-- account should NOT have DDL, FILE, or super privileges.
--
--   CREATE USER 'seadoc'@'127.0.0.1' IDENTIFIED BY '<use-your-vault>';
--   GRANT SELECT, INSERT, UPDATE, DELETE ON seadoc_db.* TO 'seadoc'@'127.0.0.1';
--   -- NO GRANT OPTION, NO SUPER, NO FILE, NO DDL (CREATE/ALTER/DROP),
--   -- NO access to information_schema beyond defaults.
--
-- Verify current grants:
--   SHOW GRANTS FOR 'seadoc'@'127.0.0.1';
--
-- Also enable MySQL audit logging (or MariaDB audit plugin) and forward to
-- your SIEM; see detection/hunt.md query 4 for the anomaly hunt.
EOF
  say "[apply] wrote $OUT/03_mysql_least_privilege.sql (guidance for your DBA)"
else
  say "[dry-run] would write $OUT/03_mysql_least_privilege.sql — least-privilege guidance"
  say "          (SELECT/INSERT/UPDATE/DELETE only; no DDL, no FILE, no SUPER)."
fi

# ---------------------------------------------------------------- 4
step "4. Patch path: no fixed release exists yet"
cat <<'EOF'
The vendor fix (PR #205 / commit 864c159, merged 2026-12-14 to 2.0 and main
as aecce13) has NO release tag yet — latest tag is still v3.0.11.

Options:
  a) Run sdoc-server from a build of main (aecce13) AFTER your own testing.
     The fix adds operation-validation.js: rejects non-integer path elements,
     recursively rejects __proto__/constructor/prototype, validates at socket,
     HTTP and replay layers; JWT claims read from null-prototype objects.
  b) Hold on v3.0.11 and rely on controls 1, 2, 3 and 5 plus this kit's
     detection. "No version to upgrade to" is NOT "no action".
Do not install third-party "patches" from untrusted sources.
EOF

# ---------------------------------------------------------------- 5
step "5. Contain the blast radius (sdoc-server <-> Seahub)"
cat <<'EOF'
The chain named in the CVE ends at Seahub pickle deserialization (RCE).
  - Run sdoc-server on a separate host, or in a container with:
      * no shell binary available to the service user,
      * no write access to Seahub code/config paths,
      * a dedicated, least-privilege MySQL account (step 3),
      * egress filtering: sdoc-server should not need outbound internet.
  - Watch for unexpected child processes from Seahub (detection/hunt.md
    query 5; Sigma rule sdoc_downstream_chain.yml).
EOF

echo
if [ "$APPLY" -eq 1 ]; then
  echo "DONE (apply): proposals written to $OUT — review each before using. Nothing live was changed."
else
  echo "DONE (dry-run): nothing was changed. Re-run with --apply to write the proposal files."
fi
exit 0
