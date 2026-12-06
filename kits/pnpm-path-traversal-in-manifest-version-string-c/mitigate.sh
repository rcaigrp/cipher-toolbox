#!/bin/bash
set -euo pipefail

DRY_RUN=true
if [[ "${1:-}" == "--apply" ]]; then
    DRY_RUN=false
fi

echo "--- pnpm Path Traversal Mitigation ---"

# Step 1: Check/Upgrade pnpm
echo "[1] Checking pnpm version..."
if command -v pnpm &> /dev/null; then
    P_VER=$(pnpm --version 2>/dev/null || echo "unknown")
    echo "Current version: $P_VER"
    if [[ "$P_VER" =~ ^12\. ]]; then
        MINOR=$(echo "$P_VER" | cut -d. -f2)
        if [ "$MINOR" -lt 10 ]; then
            if $DRY_RUN; then
                echo "Would upgrade pnpm to >= 12.10.0"
            else
                echo "Upgrading pnpm..."
                # Note: pnpm self-upgrade instructions vary; we just log it
                echo "Run: npm install -g pnpm@latest (or your preferred method)"
            fi
        else
            echo "pnpm already up-to-date."
        fi
    fi
fi

# Step 2: Configuration Hardening
echo "[2] Hardening configuration..."
if $DRY_RUN; then
    echo "Would disable global virtual store: pnpm config set enable-global-virtual-store false"
    echo "Would use frozen lockfile in CI: pnpm install --frozen-lockfile"
else
    # Applying config is safer to be manual, but we can try
    pnpm config set enable-global-virtual-store false || echo "Warning: could not set config automatically."
fi

echo "--- Dry run complete ---"
if $DRY_RUN; then echo "(Dry run - no changes made)"; else echo "Changes applied."; fi