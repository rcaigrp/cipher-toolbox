#!/usr/bin/env bash
# tests/test_version_logic.sh - regression tests for check_exposure.sh's
# kernel-version verdict, which decides "LIKELY PATCHED" vs "not proven patched".
#
# A wrong here means telling an admin their host is safe when it is not, so the
# cases are pinned: the running kernel is only called patched when a fixed
# release of ITS OWN series is at or below it.
#
# Reads only; sends no packets; needs no root. Fake `uname -r` and `os-release`
# feed the script, so this runs on any Linux box.
set -u
KIT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

PASS=0; FAIL=0

# $1=kernel string  $2=os id (ubuntu|debian|none)  $3=expected exit  $4=expected cited fix (or NONE)
case_test() {
  local kern="$1" os="$2" exp_rc="$3" exp_match="$4"
  local bin="$TMP/bin_${PASS}_${FAIL}"
  mkdir -p "$bin"
  cat > "$bin/uname" <<EOF
#!/bin/sh
if [ "\${1:-}" = "-r" ]; then echo "$kern"; exit 0; fi
exec /usr/bin/uname "\$@"
EOF
  chmod +x "$bin/uname"

  # Point the script's os-release read at a stub so the distro branch is testable.
  local script="$TMP/ce_$$.sh"
  sed "s|\. /etc/os-release 2>/dev/null|. '$TMP/osrelease' 2>/dev/null|" \
      "$KIT/check_exposure.sh" > "$script"
  printf 'ID=%s\n' "$os" > "$TMP/osrelease"

  local out rc got_match got_rc
  out=$(PATH="$bin:$PATH" bash "$script" 2>&1); rc=$?
  got_match=$(printf '%s\n' "$out" | grep -oE 'Fixed release for this series: [^ ]+' | head -1 | sed 's/.*: //')
  got_match=${got_match:-NONE}

  if [ "$rc" = "$exp_rc" ] && [ "$got_match" = "$exp_match" ]; then
    PASS=$((PASS+1))
    printf 'PASS: %-24s (%s) exit=%s match=%s\n' "$kern" "$os" "$rc" "$got_match"
  else
    FAIL=$((FAIL+1))
    printf 'FAIL: %-24s (%s) expected exit=%s match=%s, got exit=%s match=%s\n' \
      "$kern" "$os" "$exp_rc" "$exp_match" "$rc" "$got_match"
  fi
  rm -f "$script"
}

echo "== check_exposure.sh version verdict =="

# --- upstream stable series: only the kernel's own series counts ----------
case_test 6.1.190  none 0 6.1.190     # exactly the 6.1 fix -> patched
case_test 6.1.189  none 1 NONE        # one below its series fix -> not proven
case_test 6.1.191  none 0 6.1.190     # above its series fix -> patched
case_test 5.10.272 none 0 5.10.272
case_test 5.10.100 none 1 NONE
case_test 5.15.223 none 0 5.15.223
case_test 5.15.222 none 1 NONE
case_test 6.6.159  none 0 6.6.159
case_test 6.6.158  none 1 NONE
case_test 6.12.113 none 0 6.12.113
case_test 6.18.56  none 0 6.18.56
case_test 6.18.55  none 1 NONE
case_test 7.2.10   none 0 7.2.10
case_test 7.2.9    none 1 NONE
case_test 4.19.0   none 1 NONE        # series absent from the table

# --- Ubuntu package versions ---------------------------------------------
case_test 7.0.0-43.43-generic     ubuntu 0 7.0.0-43.43
case_test 7.0.0-48-generic        ubuntu 0 7.0.0-43.43   # newer revision, same fix
case_test 7.0.0-40.40-generic     ubuntu 1 NONE
case_test 6.8.0-149.149-generic   ubuntu 0 6.8.0-149.149
case_test 6.8.0-100.100-generic   ubuntu 1 NONE
case_test 5.15.0-203.213-generic  ubuntu 0 5.15.0-203.213
case_test 5.15.0-100.100-generic  ubuntu 1 NONE

# --- Debian package versions ---------------------------------------------
case_test 6.1.190-1-amd64   debian 0 6.1.190-1
case_test 6.1.0-28-amd64    debian 1 NONE
case_test 6.12.113-1-amd64  debian 0 6.12.113-1
case_test 6.12.5-1-amd64    debian 1 NONE

echo
echo "RESULT: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]