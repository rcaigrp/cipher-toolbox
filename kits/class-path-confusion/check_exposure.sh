#!/bin/bash
# Read-only scan of local app source (no network, no exploit). Flags framework dispatch/raw-path patterns.
set -u
TARGET="${1:-.}"
cd "$TARGET" || { echo "target not found"; exit 2; }
echo "== scanning $(pwd) for raw-path/config dispatch patterns =="
grep -rniE 'getRequestURI\(|getRequestURL\(|request\.getPathInfo\(|getServletPath\(|getRawPath\(|getRequestURI|uri-pattern|servlet-class.*action' . 2>/dev/null | grep -v node_modules | grep -v '\.git/' | head -60
echo
echo "== done =="
