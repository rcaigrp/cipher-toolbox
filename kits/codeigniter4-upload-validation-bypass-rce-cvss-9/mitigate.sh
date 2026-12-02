#!/bin/bash
# DRY-RUN by default. Pass --apply to make changes.
set -euo pipefail
APPLY=0
[ "${1:-}" = "--apply" ] && APPLY=1

run() { if [ "$APPLY" = 1 ]; then echo "APPLY: $*"; "$@"; else echo "DRY-RUN: $*"; fi; }

echo "== CodeIgniter4 upload bypass mitigation (4.7.5+) =="
echo "-- Step 1: upgrade codeigniter4/framework to >= 4.7.5"
run composer require 'codeigniter4/framework:^4.7.5'

echo "-- Step 2: ensure upload directories are NOT web-accessible / PHP-executing"
echo "       (manual: move upload dir outside webroot, or deny PHP via .htaccess / nginx location 'location ~ \\.php$ { deny all; }')"

echo "-- Step 3: server-side rename of uploads (never trust client filename)"
echo "       (manual: set new filename from server-generated random name; e.g. bin2hex(random_bytes(16)).PLACEHOLDER_EXT)"

echo "-- Step 4: post-upload content check"
echo "       (manual: re-read uploaded file, verify it is a real image via finfo/getimagesize, reject if MIME/extension mismatch)"

echo "-- Step 5: block trailing-dot / double-extension filenames (is_image/ext_in with server-side canonicalization)"

if [ "$APPLY" != 1 ]; then echo "(dry-run only; re-run with --apply to perform composer upgrade)"; fi
