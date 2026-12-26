#!/usr/bin/env bash
#
# mitigate.sh — hardening / workaround steps for CVE-2026-160205
# (dots.ocr demo/demo_gradio_batch.py: unauthenticated code injection through
#  the "advanced script panel"; demo bound to 0.0.0.0 with no auth).
#
# DRY-RUN BY DEFAULT. Nothing is changed unless you pass --apply.
#
# The vendor-side guidance (Aeon advisory) is two things: stop exposing the demo
# on a shared/public network, and set BOTH server_name values to 127.0.0.1.
# This script implements that plus the compensating controls a team can put in
# place while the code is still unpatched upstream.
#
#   ./mitigate.sh                 # show everything it would do, change nothing
#   ./mitigate.sh --list          # list candidate demo copies / services only
#   ./mitigate.sh --apply         # apply the changes marked safe
#   ./mitigate.sh --file PATH     # target one demo_gradio_batch.py explicitly
#   ./mitigate.sh --backup-dir D  # where backups go (default: ./mitigate-backups)
#   ./mitigate.sh --no-patch      # skip source edits (config/firewall advice only)
#   ./mitigate.sh --revert BAK    # restore a backup over the live file
#   ./mitigate.sh --revert BAK --target PATH   # ...or name the file to restore
#
# Every edit is written to a timestamped backup first.
set -u

DRYRUN=1
LIST_ONLY=0
BACKUP_DIR="./mitigate-backups"
TARGET_FILE=""
REVERT=""
PATCH_SRC=1
NO_COLOR=0

usage() { sed -n '14,26p' "$0"; }

while [ $# -gt 0 ]; do
  case "$1" in
    --apply) DRYRUN=0; shift ;;
    --dry-run|--no-apply) DRYRUN=1; shift ;;
    --list) LIST_ONLY=1; shift ;;
    --file|--target) TARGET_FILE="${2:-}"; shift 2 ;;
    --backup-dir) BACKUP_DIR="${2:-}"; shift 2 ;;
    --no-patch) PATCH_SRC=0; shift ;;
    --revert) REVERT="${2:-}"; shift 2 ;;
    --no-color) NO_COLOR=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ "$NO_COLOR" = 1 ]; then BOLD=""; RED=""; GRN=""; YLW=""; CYN=""; RST=""; else
  BOLD=$(tput bold 2>/dev/null); RED=$(tput setaf 1 2>/dev/null); GRN=$(tput setaf 2 2>/dev/null)
  YLW=$(tput setaf 3 2>/dev/null); CYN=$(tput setaf 6 2>/dev/null); RST=$(tput sgr0 2>/dev/null); fi

# ---------------------------------------------------------------- revert
if [ -n "$REVERT" ]; then
  # Reverting a backup is the recovery path, not a change to be previewed:
  # treat it as explicit (--apply) and make a safety copy of the current file.
  DRYRUN=0
  if [ ! -f "$REVERT" ]; then echo "no such backup file: $REVERT" >&2; exit 2; fi

  # Work out which live file the backup belongs to.
  base=$(basename "$REVERT")
  stripped=$(printf '%s' "$base" | sed -E 's/\.[0-9]{8}-[0-9]{6}$//')
  if [ "$stripped" = "$base" ]; then
    echo "backup name has no .YYYYMMDD-HHMMSS suffix: $base" >&2; exit 2
  fi

  if [ -n "$TARGET_FILE" ]; then
    dest="$TARGET_FILE"
  else
    # look for the live file next to where the backup was taken from
    candidate="$(dirname "$REVERT")/$stripped"
    if [ -f "$candidate" ]; then
      dest="$candidate"
    else
      found=$(find . -maxdepth 6 -name "$stripped" -not -path "$BACKUP_DIR/*" 2>/dev/null | head -1)
      if [ -n "$found" ]; then dest="$found"; fi
    fi
  fi

  if [ -z "${dest:-}" ] || [ ! -f "$dest" ]; then
    echo "cannot find the live file this backup belongs to." >&2
    echo "re-run with:  $0 --revert $REVERT --target /path/to/$stripped" >&2
    exit 2
  fi

  printf '\n%s==> Revert%s\n' "$CYN$BOLD" "$RST"
  printf '  backup: %s\n  target: %s\n' "$REVERT" "$dest"
  if [ "$DRYRUN" = 1 ]; then
    printf '  %s[DRY-RUN]%s would copy the backup over the target. Add --apply.\n' "$YLW" "$RST"
    diff -u "$dest" "$REVERT" 2>/dev/null | head -20 || true
    exit 0
  fi
  safe="$dest.pre-revert.$(date +%Y%m%d-%H%M%S)"
  cp -a "$dest" "$safe" 2>/dev/null || true
  cp -a "$REVERT" "$dest" || { echo "restore failed" >&2; exit 1; }
  [ -f "$safe" ] && printf '  safety copy of the replaced file: %s\n' "$safe"
  printf '  %s[RESTORED]%s %s\n' "$GRN" "$RST" "$dest"
  exit 0
fi

hdr() { printf '\n%s==> %s%s\n' "$CYN$BOLD" "$*" "$RST"; }

hdr "CVE-2026-160205 mitigation"
if [ "$DRYRUN" = 1 ]; then
  printf '%sDRY-RUN MODE — nothing will be changed. Add --apply to make changes.%s\n' "$YLW" "$RST"
else
  printf '%sAPPLY MODE — changes will be made (backups in %s).%s\n' "$GRN" "$RST" "$BACKUP_DIR"
fi
printf 'Read-only pre-checks run either way.\n'

# ------------------------------------------------- 1. what is on this box?
hdr "1. Current exposure (read-only)"
SELF_DIR="$(cd "$(dirname "$0")" && pwd)"
if command -v python3 >/dev/null 2>&1 && [ -f "$SELF_DIR/check_exposure.py" ]; then
  TMPJ="$(mktemp)"
  if python3 "$SELF_DIR/check_exposure.py" --json --search-root /home --search-root /opt \
        --search-root /srv --search-root /data --search-root /workspace > "$TMPJ" 2>/dev/null; then
    python3 - "$TMPJ" <<'PY' 2>/dev/null || sed -n '1,20p' "$TMPJ"
import json, sys
d = json.load(open(sys.argv[1]))
print("   demo copies found:", d["demo_files_found"])
for f in d["findings"][:12]:
    print("   [%s] %s" % (f["severity"], f["file"]))
    for x in f["detail"][:3]:
        print("        - " + x)
if not d["findings"]:
    print("   no findings from check_exposure.py")
PY
  else
    printf '   (check_exposure.py returned an error; run it yourself: python3 %s/check_exposure.py)\n' "$SELF_DIR"
  fi
  rm -f "$TMPJ"
else
  printf '   (check_exposure.py not found next to this script; skipping)\n'
fi

if command -v ss >/dev/null 2>&1; then
  printf '\n  TCP listeners on demo-ish ports:\n'
  ss -tulnp 2>/dev/null | awk 'NR==1 || $5 ~ /:(7860|7861|8080|8188|8501)$/' \
    || printf '    (ss unavailable)\n'
fi

# --------------------------------------------- 2. locate the demo file(s)
hdr "2. Candidate demo copies"
CANDIDATES=()
if [ -n "$TARGET_FILE" ]; then
  if [ -f "$TARGET_FILE" ]; then CANDIDATES+=("$TARGET_FILE"); else
    echo "  no such file: $TARGET_FILE" >&2; exit 2; fi
else
  while IFS= read -r f; do
    [ -n "$f" ] && CANDIDATES+=("$f")
  done < <(find /home /opt /srv /data /workspace /tmp -maxdepth 8 \
             -name 'demo_gradio_batch.py' -not -path '*/.git/*' 2>/dev/null | head -40)
fi

if [ "${#CANDIDATES[@]}" -eq 0 ]; then
  printf '  none found in the default roots — nothing to patch here.\n'
  printf '  (If it lives elsewhere, re-run with --file /path/demo_gradio_batch.py)\n'
else
  for f in "${CANDIDATES[@]}"; do
    printf '   %s\n' "$f"
    grep -n 'server_name' "$f" 2>/dev/null | sed 's/^/       /' | head -6
  done
fi

if [ "$LIST_ONLY" = 1 ]; then
  hdr "Done (--list: no actions attempted)"; exit 0
fi

# ---------------------------------------------- 3. rebind server_name
hdr "3. Rebind the demo to loopback (vendor guidance)"
# Upstream has TWO launch() blocks, both server_name="0.0.0.0". Only the
# literal bind address is rewritten; nothing else in the file is touched.
for f in ${CANDIDATES[@]+"${CANDIDATES[@]}"}; do
  [ -f "$f" ] || continue
  if [ "$PATCH_SRC" = 0 ]; then
    printf '  [SKIP] --no-patch given, not editing %s\n' "$f"; continue
  fi
  hits=$(grep -cE 'server_name[[:space:]]*=[[:space:]]*["'"'"']0\.0\.0\.0["'"'"']' "$f" 2>/dev/null || true)
  if [ "${hits:-0}" -eq 0 ]; then
    printf '  [OK]   %s — no 0.0.0.0 literal server_name; nothing to rebind.\n' "$f"; continue
  fi
  printf '  %s: %s launch() site(s) bound to 0.0.0.0\n' "$f" "$hits"
  if [ "$DRYRUN" = 1 ]; then
    printf '  %s[DRY-RUN]%s would back up to %s/ and rewrite server_name="0.0.0.0" -> "127.0.0.1" (all sites)\n' \
      "$YLW" "$RST" "$BACKUP_DIR"
    grep -n 'server_name' "$f" | sed 's/^/         before: /'
  else
    mkdir -p "$BACKUP_DIR"
    cp -a "$f" "$BACKUP_DIR/$(basename "$f").$(date +%Y%m%d-%H%M%S)"
    sed -i -E 's/(server_name[[:space:]]*=[[:space:]]*)(["'"'"'])0\.0\.0\.0\2/\1\2127.0.0.1\2/g' "$f"
    printf '  %s[APPLY]%s   edited %s (backup in %s)\n' "$GRN" "$RST" "$f" "$BACKUP_DIR"
    grep -n 'server_name' "$f" | sed 's/^/         after:  /'
  fi
done

# ------------------------------------------------- 4. optional auth= hint
hdr "4. Authentication (compensating control)"
for f in ${CANDIDATES[@]+"${CANDIDATES[@]}"}; do
  [ -f "$f" ] || continue
  grep -q '\.launch[[:space:]]*(' "$f" 2>/dev/null || continue
  if grep -qzoP '\.launch\s*\([^)]{0,400}?auth\s*=' "$f" 2>/dev/null; then
    printf '  [OK]   %s already passes an auth= argument to launch().\n' "$f"
  else
    printf '  [MANUAL] %s has no auth= on launch(). Gradio supports\n' "$f"
    printf '             app.launch(auth=(("user","CHANGE_ME"), ...), auth_message="...")\n'
    printf '           or auth=<callable>. This script does NOT write credentials for you.\n'
  fi
done

# ------------------------------------------------------ 5. firewall hints
hdr "5. Host firewall (only if this box serves the demo)"
if command -v nft >/dev/null 2>&1; then
  printf '  %s suggestion only, NOT run:%s\n' "$YLW" "$RST"
  printf '      nft add rule inet filter input ip saddr <ADMIN_CIDR> tcp dport 7860 accept\n'
  printf '      nft add rule inet filter input tcp dport 7860 drop\n'
elif command -v ufw >/dev/null 2>&1; then
  printf '  ufw present. Suggestion only, NOT run: ufw deny 7860/tcp (allow your admin net first).\n'
else
  printf '  no nft/ufw found; no firewall action suggested.\n'
fi

# --------------------------------------------------- 6. process isolation
hdr "6. If the demo must stay reachable (manual, never automated here)"
cat <<'TXT'
  - Run the demo as an unprivileged, dedicated user (no SSH key, no cloud creds,
    no read access to anything you would not publish).
  - Run it in a container with --network=none or a tight bridge, read-only
    rootfs plus one writable tmpfs, and no host mounts except the input dir.
  - Put SSO or basic auth on a reverse proxy in front; publish nothing on
    0.0.0.0 directly.
  - Watch the demo user for new child processes, outbound connections and file
    writes: code execution as the demo user is the first step, not the end.
    See detection/ and hunt.md in this kit.
TXT

hdr "Summary"
if [ "$DRYRUN" = 1 ]; then
  printf '  DRY-RUN complete. Nothing was modified. Re-run with --apply to make the\n'
  printf '  loopback edit (backup + rewrite of server_name literals only).\n'
else
  printf '  Applied. Verify with:  python3 %s/check_exposure.py\n' "$SELF_DIR"
  printf '  Backups:               %s\n' "$BACKUP_DIR"
  printf '  Revert one:            %s --revert %s/<name>.<timestamp>\n' "$0" "$BACKUP_DIR"
fi
exit 0
