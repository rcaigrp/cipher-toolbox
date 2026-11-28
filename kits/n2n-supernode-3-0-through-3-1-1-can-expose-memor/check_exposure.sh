#!/bin/bash

# Check for n2n supernode version and exposure status
# This script checks if the system is running an affected version of n2n supernode

echo "Checking for n2n supernode exposure..."

# Check if n2n_supernode is installed
if ! command -v n2n_supernode &> /dev/null; then
    echo "n2n_supernode not found on this system"
    exit 1
fi

# Get the version
VERSION=$(n2n_supernode --version 2>&1 | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)

if [ -z "$VERSION" ]; then
    echo "Could not determine n2n_supernode version"
    exit 1
fi

echo "Found n2n_supernode version: $VERSION"

# Check if version is in the vulnerable range (3.0 through 3.1.1)
if [[ "$VERSION" =~ ^3\.(0|1)\.(0|1)$ ]]; then
    echo "CRITICAL: This version ($VERSION) is in the vulnerable range (3.0-3.1.1)"
    echo "Action required: Restrict UDP access to authorized peers"
    exit 2
elif [[ "$VERSION" =~ ^3\.(0|1)\.[2-9] ]]; then
    echo "INFO: This version ($VERSION) is not vulnerable (3.1.2+)"
    exit 0
else
    echo "INFO: Version $VERSION may be affected - manual verification needed"
    exit 1
fi