#!/usr/bin/env python3
"""
Test script for check_weakrandom.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from check_weakrandom import check_weak_random

def test_insecure_code():
    """Test with insecure code file"""
    result = check_weak_random('test_files/insecure_code.py')
    assert len(result) > 0, "Should detect insecure random usage"
    print("✅ Insecure code detection works")

def test_secure_code():
    """Test with secure code file"""
    result = check_weak_random('test_files/secure_code.py')
    # Should find at least one insecure pattern (random.randint)
    assert len(result) > 0, "Should detect insecure random usage"
    print("✅ Secure code detection works")

if __name__ == "__main__":
    test_insecure_code()
    test_secure_code()
    print("All tests passed!")