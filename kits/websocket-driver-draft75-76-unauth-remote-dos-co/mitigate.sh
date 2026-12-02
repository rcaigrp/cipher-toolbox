#!/bin/bash
# Hardening for websocket-driver draft75/76 (CVE-2026-140004 / CVE-2026-140016).
# DRY-RUN by default. Pass --apply to actually change things.
set -euo pipefail
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1

say() { if [ "$APPLY" -eq 1 ]; then echo "APPLY: $*"; else echo "DRY-RUN: would $*"; fi; }

echo "=== websocket-driver draft75/76 mitigation ==="

# 1. npm upgrade
say "npm install websocket-driver@^0.8.0 (and check package-lock for transitive deps; ruby gem: websocket-driver >= 0.9.0)"
# 2. Edge reject: deny draft upgrades lacking Sec-WebSocket-Version: 13
say "add edge/proxy rule: reject Upgrade requests whose Sec-WebSocket-Version header is missing or != 13 (nginx/envoy/haproxy/cloudflare)"
# 3. Config: do not enable draft support (allowDrafts / allow_drafts)
say "ensure websocket-driver is NOT started with allowDrafts:true / allow_drafts:true (default is disabled for patched versions)"
# 4. Monitoring
say "alert on WebSocket handler crashes/restarts and anomalous 101/upgrade traffic lacking Sec-WebSocket-Version: 13"

if [ "$APPLY" -eq 1 ]; then
  echo "NOTE: this script is intentionally not auto-mutating package managers; run npm install / gem update manually on your own repos."
  echo "Draft handshake deny rule must be applied to your edge/proxy config — not performed here."
fi
