#!/usr/bin/env bash
# CVE-2026-147524 — yt-dlp-web-ui argument injection (<= 4.0.0)
# READ-ONLY exposure check for THIS machine only. It changes nothing and it does
# not scan or contact any other host.
#
# Exit codes:
#   0 = no evidence of exposure found on this machine
#   1 = potential exposure found (service present / API reachable / listening)
#   2 = the check could not complete (unknown) — read the output
set -u

APP="yt-dlp-web-ui"
ENDPOINT="/api/v1/execPlaylist"
FIXED_HINT="no fixed release confirmed; repo reported archived 2026-10-06"

notes=()

note() { notes+=("$1"); }

section() { printf '\n== %s ==\n' "$1"; }

# ---------------------------------------------------------------- 1. install
section "Installed $APP"
found_install=0
for c in yt-dlp-web-ui ytdlp-web-ui yt-dlp-webui; do
  if command -v "$c" >/dev/null 2>&1; then
    v="$("$c" --version 2>/dev/null | head -1)"
    [ -z "$v" ] && v="(no --version output)"
    echo "  binary '$c' on PATH: $v"
    found_install=1
  fi
done
for p in /opt/yt-dlp-web-ui /usr/local/yt-dlp-web-ui /srv/yt-dlp-web-ui \
         /usr/share/yt-dlp-web-ui "$HOME/yt-dlp-web-ui" /app; do
  if [ -d "$p" ]; then
    echo "  directory: $p"
    found_install=1
  fi
done
if [ "$found_install" = 0 ]; then
  echo "  no $APP install found in the usual locations on this machine"
else
  note "install of $APP present on this host - confirm the version manually"
fi

# ------------------------------------------------------------- 2. version text
section "Version strings in local files (best effort)"
vfiles=0
for p in /opt/yt-dlp-web-ui /usr/local/yt-dlp-web-ui /srv/yt-dlp-web-ui \
         "$HOME/yt-dlp-web-ui" /app; do
  [ -d "$p" ] || continue
  hits=$(grep -rIl --exclude-dir=.git -E 'yt-dlp-web-ui|execPlaylist' "$p" 2>/dev/null | head -5)
  if [ -n "$hits" ]; then
    echo "  files mentioning the app/endpoint under $p:"
    printf '%s\n' "$hits" | sed 's/^/    /'
    vfiles=1
  fi
done
if [ "$vfiles" = 0 ]; then
  echo "  no local file references found in the searched paths"
fi
echo "  affected range: <= 4.0.0 (all versions up to and including 4.0.0)"
echo "  fixed version:  $FIXED_HINT"

# ---------------------------------------------------------- 3. running process
section "Running processes"
# Read /proc directly: a process counts only if its argv[0] basename looks like
# the app. This avoids matching this script's own command line (which contains
# the app name) and avoids pgrep/grep pipelines altogether.
running=""
for d in /proc/[0-9]*; do
  pid=${d#/proc/}
  [ -r "$d/comm" ] || continue
  comm=$(cat "$d/comm" 2>/dev/null || true)
  case "$comm" in
    *yt-dlp-web-ui*|*ytdlp-web-ui*|*yt_dlp_web_ui*)
      args=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null || true)
      running="$running$pid $comm $args\n"
      ;;
  esac
done
if [ -n "$running" ]; then
  printf '%b' "$running"
  note "$APP process is running on this host (pid list above)"
else
  echo "  no $APP process running (checked /proc/*/comm)"
fi

# ------------------------------------------------------------- 4. listeners
section "TCP listeners (could serve the API)"
if command -v ss >/dev/null 2>&1; then
  listeners=$(ss -ltnp 2>/dev/null || true)
elif command -v netstat >/dev/null 2>&1; then
  listeners=$(netstat -ltnp 2>/dev/null || true)
else
  listeners=""
  echo "  (neither ss nor netstat available; cannot list listeners)"
fi
if [ -n "$listeners" ]; then
  printf '%s\n' "$listeners" | head -40
  # Common default ports for this kind of web UI; a listener here is a lead.
  exposed=$(printf '%s\n' "$listeners" | grep -E ':(80|443|3000|8000|8080|8081|8443|9000)\b' || true)
  if [ -n "$exposed" ]; then
    printf '\n  Listeners on common web-UI ports:\n%s\n' "$exposed"
    note "listener on a common web-UI port - check whether it serves the yt-dlp-web-ui API"
  fi
fi

# ------------------------------------------------- 5. local endpoint reachability
section "Local reachability of $ENDPOINT (loopback only, no remote probing)"
have_curl=0
command -v curl >/dev/null 2>&1 && have_curl=1
if [ "$have_curl" = 0 ]; then
  echo "  curl unavailable; skipping the local endpoint probe"
else
  reached=0
  for port in 8080 8081 3000 9000 8000 80 443; do
    # Connection attempt to our own loopback only. This is a local check, not a scan.
    # -w prints the HTTP code; on a connection failure curl exits non-zero and
    # prints 000, which we treat as "no answer".
    #
    # The affected endpoint is POST-only, so probe with POST: a service that
    # answers 405/501 to GET but 200 to POST would otherwise look "not present".
    # The body is an empty JSON object - enough to reach the handler, with no
    # injected options and nothing that could trigger a download.
    code=$(curl -s -o /dev/null -m 2 -X POST -H 'Content-Type: application/json' \
             -d '{}' -w '%{http_code}' "http://127.0.0.1:$port$ENDPOINT" 2>/dev/null)
    [ -z "$code" ] && code="000"
    if [ "$code" != "000" ]; then
      echo "  POST http://127.0.0.1:$port$ENDPOINT -> HTTP $code"
      reached=1
    fi
  done
  if [ "$reached" = 1 ]; then
    note "the $ENDPOINT endpoint answered on loopback - the API is reachable locally"
  else
    echo "  endpoint did not answer on the common local ports"
  fi
fi

# ------------------------------------------------------------- 6. service unit
section "Systemd service / container references"
if command -v systemctl >/dev/null 2>&1; then
  units=$(systemctl list-units --all --type=service 2>/dev/null | grep -i "$APP" || true)
  if [ -n "$units" ]; then
    printf '%s\n' "$units"
    note "systemd service for $APP present"
  fi
fi
if command -v docker >/dev/null 2>&1; then
  ctrs=$(docker ps -a --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null | grep -i "$APP" || true)
  if [ -n "$ctrs" ]; then
    printf '%s\n' "$ctrs"
    note "docker container for $APP present"
  fi
fi
if command -v podman >/dev/null 2>&1; then
  pctr=$(podman ps -a --format '{{.Names}} {{.Image}} {{.Status}}' 2>/dev/null | grep -i "$APP" || true)
  if [ -n "$pctr" ]; then
    printf '%s\n' "$pctr"
    note "podman container for $APP present"
  fi
fi

# ------------------------------------------------------------------ verdict
printf '\n== VERDICT ==\n'
if [ ${#notes[@]} -eq 0 ]; then
  echo "  No evidence of $APP on this machine. Nothing to mitigate here."
  echo "  (This checks this host only. Inventory your other hosts separately.)"
  echo "  Exit 0 = no local exposure evidence."
  exit 0
fi
printf '  Potential exposure found (%s):\n' "$APP"
for n in "${notes[@]}"; do echo "    - $n"; done
echo
echo "  Action: run ./mitigate.sh (dry-run first) and restrict access to $ENDPOINT."
echo "  Exit 1 = potential exposure. This script made no changes."
exit 1
