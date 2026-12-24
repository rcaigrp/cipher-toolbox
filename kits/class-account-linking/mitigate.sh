#!/usr/bin/env bash
# mitigate.sh — dry-run-by-default mitigation helper for the account-linking class.
#
# It never edits anything unless you pass --apply. With --apply it ONLY:
#   - comments out explicit auto-link keys it was pointed at (file + key given as args),
#   - prints a checklist of config changes to make by hand (the rest is product-specific
#     and must not be scripted blind).
#
# Usage:
#   mitigate.sh                        # dry run: show plan, change nothing
#   mitigate.sh --apply FILE KEY       # dry-run the edit, then apply it (comments out KEY: true)
#
# Defensive tool. Read-only by default. See FORESIGHT.md.
set -euo pipefail

APPLY=0
FILE=""
KEY=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --apply) APPLY=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) if [[ -z "$FILE" ]]; then FILE="$1"; elif [[ -z "$KEY" ]]; then KEY="$1"; fi; shift ;;
  esac
done

echo "== account-linking mitigation helper (dry-run by default) =="

if [[ $APPLY -eq 0 ]]; then
  cat <<'PLAN'
PLAN [DRY RUN] would do:
  1. (no file given) print the manual checklist below.
  2. with --apply FILE KEY: comment out 'KEY: true' / 'KEY = true' lines in FILE
     (backup FILE.bak first), for keys like accountLinking / autoLink / auto_link_by_email.

MANUAL CHECKLIST (product-specific — do these by hand, per product):
  [ ] Disable auto-link-by-email in every auth product (require confirmed link step).
  [ ] Require local emailVerified=TRUE in addition to provider-verified email.
  [ ] Rate-limit + lockout on all verification/OTP/magic-link/password-reset endpoints.
  [ ] Verify OTP codes use a CSPRNG, >=128 bits, single-use, short expiry.
  [ ] Audit-log every identity link/unlink; alert on unlink-then-relink.
  [ ] Run detection/class-account-linking.yml rules in the SIEM.
  [ ] Run check_exposure.py across repos/deploy configs.
PLAN
  echo "[DRY RUN] nothing changed."
  exit 0
fi

# --apply path
if [[ -z "$FILE" || -z "$KEY" ]]; then
  echo "error: --apply needs FILE and KEY" >&2
  exit 2
fi
if [[ ! -f "$FILE" ]]; then
  echo "error: no such file: $FILE" >&2
  exit 2
fi

echo "[APPLY] would comment out '$KEY: true'-style lines in $FILE"
cp -a "$FILE" "$FILE.bak"
echo "[APPLY] backup written: $FILE.bak"
# comment out lines of the form  KEY: true / KEY = true / "KEY": true
sed -E -i.bak-edit "s/^([[:space:]]*(\"?)${KEY}\2[[:space:]]*[:=][[:space:]]*(true|True|TRUE|\\{).*)$/# mitigated-by-account-linking-kit \\1/" "$FILE"
echo "[APPLY] done. Review the diff: diff $FILE.bak $FILE"
echo "[APPLY] REMINDER: this only touches the one key you named. The rest of the checklist is manual."
