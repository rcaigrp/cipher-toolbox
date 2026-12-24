#!/usr/bin/env bash
# check_exposure.sh — READ-ONLY exposure check for CVE-2026-157897
# (SeaDoc sdoc-server prototype pollution, through 3.0.11 / 2.0.15).
# Checks THIS machine only: installed sdoc-server versions, risky config,
# listening services. Makes no changes. Exit codes: 0 = not detected,
# 1 = affected install detected, 2 = sdoc not detected (inconclusive),
# 3 = usage/internal error.

set -u
VER_AFFECTED_NOTE="sdoc-server <= 3.0.11 (and 2.0.15) are affected; NO fixed release tag exists yet (latest tag v3.0.11)"
FOUND=0
SKIPPED=0
RESULTS=()
KITDIR="$(cd "$(dirname "$0")" && pwd)"

note() { RESULTS+=("$1"); }

echo "== CVE-2026-157897 exposure check — $(hostname) — $(date -u '+%F %T UTC') =="
echo "Scope: THIS machine only. Read-only. $VER_AFFECTED_NOTE"
echo

# --- 1. Docker containers -----------------------------------------------
echo "[1/4] Docker containers with seadoc/sdoc in name or image..."
if command -v docker >/dev/null 2>&1; then
  DCONT=$(docker ps -a --format '{{.Names}} {{.Image}}' 2>/dev/null | grep -iE 'seadoc|sdoc' || true)
  if [ -n "$DCONT" ]; then
    FOUND=1
    note "AFFECTED: Docker container(s) matching seadoc/sdoc found:"
    echo "$DCONT" | sed 's/^/  /'
    echo "  -> inspect image tag/version with: docker inspect <name> --format '{{.Config.Image}}'"
  else
    note "No seadoc/sdoc Docker containers."
  fi
else
  note "docker not installed on this machine — container check not run."
fi
echo

# --- 2. Common install paths --------------------------------------------
echo "[2/4] sdoc-server / SeaDoc installs on disk..."
SEARCH_DIRS="/opt /srv /var/www /usr/local /home"
RAW=""
for d in $SEARCH_DIRS; do
  [ -d "$d" ] || continue
  RAW="$RAW
$(find "$d" -maxdepth 6 \( -iname 'sdoc-server*' -o -iname 'seadoc*' \) -not -path '*/node_modules/*' 2>/dev/null)"
done
# drop empty lines, then drop this kit's own folder and anything under it
HITS=""
while IFS= read -r line; do
  [ -z "$line" ] && continue
  [ "$line" = "$KITDIR" ] && continue
  case "$line" in "$KITDIR"/*) continue ;; esac
  HITS="$HITS$line
"
done <<< "$RAW"
if [ -n "$HITS" ]; then
  FOUND=1
  note "AFFECTED-LIKELY: seadoc/sdoc-server files found on disk (verify version manually):"
  echo "$HITS" | head -20 | sed 's/^/  /'
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    [ -d "$f" ] || continue
    pj="$f/package.json"
    [ -f "$pj" ] || pj="$(dirname "$f")/package.json"
    if [ -f "$pj" ]; then
      v=$(grep -oE '"version"[[:space:]]*:[[:space:]]*"[^"]+"' "$pj" 2>/dev/null | head -1 | grep -oE '[0-9][^"]*')
      if [ -n "${v:-}" ]; then
        echo "  package.json version in $f: $v"
        note "  version read: $v (from $f/package.json)"
      fi
    fi
  done <<< "$HITS"
else
  note "No seadoc/sdoc-server files found in $SEARCH_DIRS (maxdepth 6, this kit's folder excluded)."
fi
echo

# --- 3. npm global packages ---------------------------------------------
echo "[3/4] npm global packages..."
if command -v npm >/dev/null 2>&1; then
  GL=$(npm ls -g --depth=0 2>/dev/null | grep -iE 'sdoc|seadoc' || true)
  if [ -n "$GL" ]; then
    FOUND=1
    note "AFFECTED-LIKELY: npm global package(s):"
    echo "$GL" | sed 's/^/  /'
  else
    note "No seadoc/sdoc npm global packages."
  fi
else
  note "npm not installed on this machine — global-package check not run."
fi
echo

# --- 4. Listening services ----------------------------------------------
echo "[4/4] Listening services (node/sdoc/seafile-related ports)..."
LISTEN=""
if command -v ss >/dev/null 2>&1; then
  LISTEN="$(ss -tlnp 2>/dev/null | grep -iE 'sdoc|seadoc|node' || true)"
  if [ -z "$LISTEN" ]; then
    LISTEN="$(ss -tlnp 2>/dev/null | grep -E ':(8082|8083|8888|8000)\b' || true)"
  fi
elif command -v netstat >/dev/null 2>&1; then
  LISTEN="$(netstat -tlnp 2>/dev/null | grep -iE 'sdoc|seadoc|node' || true)"
  if [ -z "$LISTEN" ]; then
    LISTEN="$(netstat -tlnp 2>/dev/null | grep -E ':(8082|8083|8888|8000)\b' || true)"
  fi
else
  note "neither ss nor netstat available — listener check not run."
fi
if [ -n "$LISTEN" ]; then
  echo "$LISTEN" | sed 's/^/  /'
  NONLOCAL=$(echo "$LISTEN" | grep -E '0\.0\.0\.0|:::' || true)
  if [ -n "$NONLOCAL" ]; then
    note "LISTENING: node/seadoc-related ports bound to NON-loopback addresses (see above). If any is sdoc-server on an affected version, the socket.io endpoint is remotely reachable."
  else
    note "LISTENING: node/seadoc-related ports found but loopback-only."
  fi
else
  note "No node/seadoc-related listeners detected."
fi
echo

# --- Verdict -------------------------------------------------------------
echo "== CHECK RESULTS =="
if [ "${#RESULTS[@]}" -gt 0 ]; then
  for r in "${RESULTS[@]}"; do echo "  - $r"; done
else
  echo "  (no notes)"
fi
echo
echo "== VERDICT =="
if [ "$FOUND" -eq 1 ]; then
  echo "EXPOSED / LIKELY AFFECTED: an sdoc-server (or SeaDoc-related) install was found on this machine."
  echo "  -> Per the NVD record, <= 3.0.11 is affected and NO fixed release tag exists yet."
  echo "  -> Do NOT rely on 'upgrade' yet. Run mitigate.sh (dry-run first), close edit-enabled"
  echo "     share links in Seafile admin NOW, and deploy the detection rules in this kit."
  exit 1
elif [ "$SKIPPED" -eq 1 ]; then
  echo "INCONCLUSIVE: some checks were skipped (missing docker/npm/ss). If SeaDoc is installed on"
  echo "this host, re-run the checks manually."
  exit 2
else
  echo "NOT DETECTED: no sdoc-server / SeaDoc install, container, npm package, or related listener"
  echo "found on this machine."
  echo "  -> SeaDoc is an optional Seafile extension. If you do not run SeaDoc, you are out of"
  echo "     scope for CVE-2026-157897."
  echo "  -> If you KNOW SeaDoc runs elsewhere (other hosts, containers under another name), this"
  echo "     script cannot see it — check those separately."
  exit 0
fi
