#!/bin/sh
# Compatibility shim: delegates to mitigate.py (dry-run default)
exec python3 "$(dirname "$0")/mitigate.py" "$@"
