#!/bin/bash
# Read-only scan of local app source (no network, no exploit). Flags framework dispatch/raw-path patterns.
set -u
if [ "${1:-}" = "--help" ] || [ "${1:-}" = "-h" ]; then
  echo "Usage: check_exposure.sh [path]   (default: .)"
  echo "Read-only grep of a local source tree for raw-path dispatch/config patterns."
  echo "Exit 2 if the target does not exist."
  exit 0
fi
TARGET="${1:-.}"
cd "$TARGET" || { echo "target not found"; exit 2; }
echo "== scanning $(pwd) for raw-path/config dispatch patterns =="
grep -rniE 'getRequestURI|getRequestURL|getServletPath|getRawPath|getPathInfo|uri-pattern|servlet-class.*action' . 2>/dev/null | grep -v node_modules | grep -v '\.git/' | head -60
echo
echo "== done =="
