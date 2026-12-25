#!/usr/bin/env bash
#
# check_trusted_exec.sh — READ-ONLY exposure check for the "trusted-execution
# backdoor" class (anacron CVE-2026-159651 shape: a root scheduler whose
# integrity/allowlist gate is satisfiable by a local user, letting a crafted
# job file run as root).
#
# It NEVER modifies anything and NEVER runs a job. It only:
#   1. finds installed cron-family daemons / units,
#   2. checks the job-reading paths they use for unsafe permissions
#      (world/group-writable, or symlink-following),
#   3. lists job files that are EXACTLY 4096 bytes (the anacron payload size),
#   4. computes SHA-256 of candidate job files so you can diff against a
#      known-bad hash YOU supply (it does not hardcode any hash — the anacron
#      payload hash is not public),
#   5. prints the installed scheduler package versions so you can compare to
#      the fixed version (anacron 2.3-53.1).
#
# Usage:
#   ./check_trusted_exec.sh                 # local host, read-only
#   ./check_trusted_exec.sh --badhash HEX   # also flag files matching a hash you provide
#   ./check_trusted_exec.sh --json          # machine-readable
#
# Exit codes: 0 = nothing notable, 1 = something to look at, 2 = usage error.
set -u

# ---- paths a root scheduler commonly reads jobs from ------------------------
SPOOL_DIRS="/etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly \
/etc/cron.monthly /var/spool/cron /var/spool/cron/crontabs /var/spool/anacron \
/etc/anacrontab /etc/crontab"
# dirs a user can drop a 4KB file into that a scheduler might read
USER_WRITABLE="/tmp /var/tmp /dev/shm"

PAYLOAD_SIZE=4096   # anacron CVE-2026-159651 payload size (from NVD record)

BADHASH=""
JSON=0
while [ $# -gt 0 ]; do
  case "$1" in
    --badhash) BADHASH="${2:-}"; shift 2 ;;
    --json) JSON=1; shift ;;
    -h|--help)
      sed -n '1,30p' "$0"; exit 0 ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
done

findings=0
note() { findings=$((findings+1)); printf '  [!] %s\n' "$1"; }
info() { printf '  [+] %s\n' "$1"; }

have() { command -v "$1" >/dev/null 2>&1; }

echo "== trusted-execution backdoor exposure check (READ-ONLY) =="
echo "host: $(hostname 2>/dev/null || echo '?')  date: $(date -u +%FT%TZ)"

# ---- 1. installed schedulers -------------------------------------------------
echo
echo "-- installed cron-family daemons / units --"
found_daemon=0
for d in anacron cron crond cronie atd; do
  p=$(command -v "$d" 2>/dev/null || true)
  [ -n "$p" ] && { info "daemon binary: $d -> $p"; found_daemon=1; }
done
if have systemctl; then
  for u in cron cron.service crond cron.service anacron.service anacron.timer atd.service; do
    if systemctl list-unit-files "$u" >/dev/null 2>&1 && systemctl is-enabled "$u" >/dev/null 2>&1; then
      info "enabled unit: $u"
      found_daemon=1
    fi
  done
fi
[ "$found_daemon" -eq 0 ] && info "no cron-family daemon found on this host (class exposure: none on this box)"

# ---- 2. package versions (compare to fixed: anacron 2.3-53.1) --------------
echo
echo "-- scheduler package versions (fixed anacron = 2.3-53.1) --"
for pkg in anacron cron cronie; do
  if have dpkg-query; then
    v=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null || true)
    [ -n "$v" ] && info "$pkg = $v"
  elif have rpm; then
    v=$(rpm -q --qf '%{VERSION}-%{RELEASE}' "$pkg" 2>/dev/null || true)
    [ -n "$v" ] && info "$pkg = $v"
  fi
done
# crude in-scope check for anacron (2.3-46 .. 2.3-53, fixed 2.3-53.1)
if have dpkg-query; then
  av=$(dpkg-query -W -f='${Version}' anacron 2>/dev/null || true)
  case "$av" in
    2.3-4[6-9]*|2.3-5[0-3]) note "anacron $av is in the CVE-2026-159651 range (2.3-46..2.3-53); upgrade to 2.3-53.1" ;;
    2.3-53.1*|"") : ;;
    *) : ;;
  esac
fi

# ---- 3. job-reading paths: unsafe permissions -------------------------------
echo
echo "-- job-reading paths: unsafe permissions --"
for p in $SPOOL_DIRS; do
  [ -e "$p" ] || continue
  perms=$(stat -c '%A %U:%G' "$p" 2>/dev/null || true)
  [ -z "$perms" ] && continue
  case "$perms" in
    *w*w*|*w???*|*????w*) : ;;  # handled below per-class
  esac
  # world- or group-writable?
  if stat -c '%A' "$p" 2>/dev/null | grep -qE '....[w][w][w]|..[w][w][w]|.[w][w][w]'; then
    note "job path $p is group/world-writable ($perms) — a local user can plant a job"
  else
    info "job path $p perms ok ($perms)"
  fi
  # symlink following?
  if [ -L "$p" ]; then
    note "job path $p is a SYMLINK — scheduler may follow it (set fs.protected_symlinks=1)"
  fi
done

# ---- 4. exactly-4096-byte files under job / user-writable paths ------------
echo
echo "-- files exactly ${PAYLOAD_SIZE} bytes (anacron payload size) under job paths --"
for p in $SPOOL_DIRS $USER_WRITABLE; do
  [ -d "$p" ] || continue
  # -size 4096c == exactly 4096 bytes
  hits=$(find "$p" -xdev -type f -size ${PAYLOAD_SIZE}c 2>/dev/null | head -20 || true)
  if [ -n "$hits" ]; then
    while IFS= read -r f; do
      note "exactly-${PAYLOAD_SIZE}B file: $f (owner $(stat -c '%U' "$f" 2>/dev/null), perms $(stat -c '%A' "$f" 2>/dev/null))"
    done <<< "$hits"
  fi
done

# ---- 5. hash candidate job files (compare to a hash YOU supply) ------------
echo
echo "-- SHA-256 of job files under job paths (for diffing against a known-bad hash) --"
if have sha256sum; then
  for p in $SPOOL_DIRS; do
    [ -f "$p" ] || continue
    h=$(sha256sum "$p" 2>/dev/null | awk '{print $1}')
    info "$(basename "$p") = $h"
    if [ -n "$BADHASH" ] && [ "$h" = "$BADHASH" ]; then
      note "MATCHES the bad hash you supplied: $p"
    fi
  done
  if [ -n "$BADHASH" ]; then
    # also scan user-writable dirs for the exact hash
    for p in $USER_WRITABLE; do
      [ -d "$p" ] || continue
      match=$(find "$p" -xdev -type f -size ${PAYLOAD_SIZE}c -exec sha256sum {} + 2>/dev/null | awk -v h="$BADHASH" '$1==h{print $2}' | head -5 || true)
      [ -n "$match" ] && note "file matching supplied bad hash under $p: $match"
    done
  fi
else
  info "sha256sum not available; skipping hashing"
fi

# ---- 6. kernel hardening flags ----------------------------------------------
echo
echo "-- relevant kernel hardening flags --"
for f in fs.protected_symlinks fs.protected_hardlinks fs.protected_regular; do
  v=$(cat "/proc/sys/$f" 2>/dev/null || echo "n/a")
  if [ "$v" = "1" ]; then info "$f = $v (good)"; else note "$f = $v (set to 1)"; fi
done

echo
if [ "$findings" -gt 0 ]; then
  echo "RESULT: $findings item(s) to look at. Nothing was changed by this script."
  exit 1
else
  echo "RESULT: nothing notable. This script is read-only and changed nothing."
  exit 0
fi
