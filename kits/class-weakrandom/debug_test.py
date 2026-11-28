#!/usr/bin/env python3

import re

# Test the current implementation logic
def test_current_implementation():
    # Simulate a line with multiple weak RNG calls
    test_line = "return random.randint(1, 10) + random.random() + random.choice([1,2,3])"
    
    insecure_patterns = [
        r'\brandom\.randint\b',
        r'\brandom\.random\b', 
        r'\brandom\.choice\b'
    ]
    
    print("Testing line:", test_line)
    print()
    
    issues = []
    for pattern in insecure_patterns:
        matches = re.finditer(pattern, test_line)
        for match in matches:
            issues.append((match.start(), match.end(), pattern))
    
    print("All patterns found on this line:")
    for start, end, pattern in sorted(issues, key=lambda x: x[0]):
        print(f"  {pattern} at positions {start}-{end}")
        
    # What we want to do is report ALL matches from the same line
    # but grouped by line number - this should be working correctly

if __name__ == "__main__":
    test_current_implementation()