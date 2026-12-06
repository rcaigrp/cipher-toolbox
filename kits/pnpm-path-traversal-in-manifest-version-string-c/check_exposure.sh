#!/bin/bash
set -euo pipefail

echo "--- pnpm Path Traversal Exposure Check ---"

# Check 1: pnpm version
if command -v pnpm &> /dev/null; then
    P_VER=$(pnpm --version 2>/dev/null || echo "unknown")
    echo "pnpm version found: $P_VER"
    # Simple check for v12 range
    if [[ "$P_VER" =~ ^12\. ]]; then
        # Extract minor
        MINOR=$(echo "$P_VER" | cut -d. -f2)
        if [ "$MINOR" -lt 10 ]; then
            echo "[!] RISKY: pnpm is v12.x < 12.10.0"
            EXPOSURE=1
        else
            echo "[OK] pnpm version is >= 12.10.0"
            EXPOSURE=0
        fi
    else
        echo "[OK] pnpm version is not in vulnerable v12 range"
        EXPOSURE=0
    fi
else
    echo "[!] pnpm not found in PATH"
    EXPOSURE=2 # Unknown status
fi

# Check 2: Global virtual store config
GLOBAL_STORE=$(pnpm config get enable-global-virtual-store 2>/dev/null || echo "unknown")
echo "Global Virtual Store config: $GLOBAL_STORE"
if [ "$GLOBAL_STORE" == "true" ]; then
    echo "[!] Risky: Global virtual store is enabled"
    EXPOSURE=1
fi

# Check 3: Hooks modified (best effort)
if [ -d ".git/hooks" ]; then
    if [ "$(find .git/hooks -type f -name '*.sample' -prune -o -type f -print | head -n 1)" ]; then
        echo "[!] Custom git hooks detected"
    fi
fi

echo "--- Result ---"
if [ "$EXPOSURE" -eq 1 ]; then
    echo "VERDICT: EXPOSED OR RISKY"
    exit 1
elif [ "$EXPOSURE" -eq 2 ]; then
    echo "VERDICT: UNKNOWN (pnpm not installed)"
    exit 2
else
    echo "VERDICT: SAFE"
    exit 0
fi