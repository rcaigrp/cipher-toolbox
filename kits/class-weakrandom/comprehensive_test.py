#!/usr/bin/env python3

# Comprehensive test for the check_weak_random script behavior
import re

def test_patterns():
    # Test cases that should trigger warnings
    insecure_cases = [
        "random.randint(1, 10)",
        "random.random()",
        "random.choice([1,2,3])",
        "randint(1, 10)",
        "random()",
        "random.uniform(1.0, 10.0)"
    ]
    
    # Test cases that should NOT trigger warnings (secure random)
    secure_cases = [
        "secrets.token_hex(16)",
        "secrets.randbelow(100)",
        "os.urandom(16)",
        "random.SystemRandom()"
    ]
    
    insecure_patterns = [
        r'\brandom\.randint\b',
        r'\brandom\.random\b', 
        r'\brandom\.choice\b',
        r'\brandom\.shuffle\b',
        r'\brandom\.sample\b',
        r'\brandom\.randrange\b',
        r'\brandint\b',
        r'\brandom\(\)\b',
        r'\brandom\.uniform\b'
    ]
    
    print("=== Testing insecure patterns ===")
    for case in insecure_cases:
        print(f"Testing: {case}")
        found_patterns = []
        for pattern in insecure_patterns:
            if re.search(pattern, case):
                found_patterns.append(pattern)
        if found_patterns:
            print(f"  Matches found: {found_patterns}")
        else:
            print("  No matches found - THIS IS A PROBLEM")
        print()
    
    print("=== Testing secure patterns ===")
    for case in secure_cases:
        print(f"Testing: {case}")
        found_patterns = []
        for pattern in insecure_patterns:
            if re.search(pattern, case):
                found_patterns.append(pattern)
        if found_patterns:
            print(f"  Matches found (FALSE POSITIVE): {found_patterns}")
        else:
            print("  No matches found - CORRECT")
        print()

if __name__ == "__main__":
    test_patterns()