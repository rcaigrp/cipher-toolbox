#!/bin/bash
# Test script to verify the kit works correctly

echo "Testing Radware exposure defense kit..."

# Test 1: Verify scripts exist and are executable
if [ -x "./check_exposure.sh" ]; then
    echo "✅ check_exposure.sh is executable"
else
    echo "❌ check_exposure.sh is not executable"
fi

if [ -x "./mitigate.sh" ]; then
    echo "✅ mitigate.sh is executable"
else
    echo "❌ mitigate.sh is not executable"
fi

# Test 2: Run help-like functionality (no actual help flag, but we can test script parsing)
echo "Testing script parsing..."
if ./check_exposure.sh > /dev/null 2>&1; then
    echo "✅ check_exposure.sh runs without syntax errors"
else
    echo "❌ check_exposure.sh has syntax errors"
fi

if ./mitigate.sh > /dev/null 2>&1; then
    echo "✅ mitigate.sh runs without syntax errors"
else
    echo "❌ mitigate.sh has syntax errors"
fi

echo "Test complete."