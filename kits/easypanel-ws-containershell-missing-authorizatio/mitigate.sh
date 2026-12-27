#!/usr/bin/env bash
# Dry-run-by-default wrapper for the Easypanel CVE-2026-160307 hardening actions.
# Usage:
#   ./mitigate.sh            # print what would change (default)
#   ./mitigate.sh --apply    # execute the actions
#   ./mitigate.sh --json     # machine-readable dry-run plan
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$here/mitigate.py" "$@"
