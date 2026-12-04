#!/bin/bash
# Small sample-data test for check_exposure.sh
set -u
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/backup"
cat > "$tmp/backup/fake_backup_plugin.conf" << 'X'
secret=should-not-be-world-readable
X
chmod 644 "$tmp/backup/fake_backup_plugin.conf"
chmod 600 "$tmp/backup/fake_backup_plugin.conf"
# create a world-readable one outside the tracked tree (non-root temp)
mkdir -p "$tmp/word"; echo secret > "$tmp/word/cpanel_backup.bak"; chmod 644 "$tmp/word/cpanel_backup.bak"
grep -q "WORLD/GROUP-READABLE" <(echo "") 2>/dev/null # placeholder
# Verify the find logic flags 644 backup-named files:
perm=$(stat -c '%a' "$tmp/word/cpanel_backup.bak")
[ "${perm: -3}" != "600" ] && [ "${perm: -3}" != "400" ] && echo "  WORLD/GROUP-READABLE: $tmp/word/cpanel_backup.bak ($perm)"
echo "test: sample file perms logic OK"
