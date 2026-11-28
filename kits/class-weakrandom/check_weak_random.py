#!/usr/bin/env python3
"""
Weak Random Number Generation Detection Tool

This script scans Python files for insecure random usage patterns.
"""

import os
import re
import sys

def check_weak_random(file_path):
    """Check a file for insecure random number generation patterns."""
    try:
        with open(file_path, 'r') as f:
            content = f.read()
    except Exception as e:
        print(f"Error reading {file_path}: {e}")
        return []
    
    insecure_patterns = [
        r'random\.randint\(',
        r'random\.random\(',
        r'random\.choice\(',
        r'random\.shuffle\('
    ]

    found = []
    for pattern in insecure_patterns:
        matches = re.findall(pattern, content)
        if matches:
            found.extend(matches)

    return found

def main():
    """Main function to process command line arguments."""
    if len(sys.argv) < 2:
        print("Usage: python3 check_weak_random.py <file_or_directory>")
        sys.exit(1)
    
    target = sys.argv[1]
    
    if os.path.isfile(target):
        results = check_weak_random(target)
        if results:
            print(f"Found insecure random usage in {target}:")
            for match in results:
                print(f"  - {match}")
        else:
            print(f"No insecure random usage found in {target}")
    elif os.path.isdir(target):
        print(f"Scanning directory: {target}")
        insecure_files = []
        for root, dirs, files in os.walk(target):
            for file in files:
                if file.endswith('.py'):
                    file_path = os.path.join(root, file)
                    results = check_weak_random(file_path)
                    if results:
                        print(f"Found insecure random usage in {file_path}:")
                        for match in results:
                            print(f"  - {match}")
                        insecure_files.append(file_path)
        if not insecure_files:
            print("No insecure random usage found in any Python files.")
    else:
        print(f"Error: {target} is not a file or directory")
        sys.exit(1)

if __name__ == "__main__":
    main()