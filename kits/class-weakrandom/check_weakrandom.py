#!/usr/bin/env python3
"""
Weak Random Number Generation Detection Tool

This script scans Python files for insecure random usage patterns.
"""

import os
import re
import sys
from typing import List

def check_weak_random(file_path: str) -> List[str]:
    """
    Check a Python file for insecure random number generation patterns.
    
    Args:
        file_path (str): Path to the Python file to analyze
        
    Returns:
        List[str]: List of matched insecure random usage patterns
    """
    try:
        with open(file_path, 'r') as f:
            lines = f.readlines()
    except Exception as e:
        print(f"Error reading {file_path}: {e}")
        return []
    
    # Define patterns for insecure random usage
    insecure_patterns = [
        r'random\.randint\(',
        r'random\.random\(',
        r'random\.choice\(',
        r'random\.shuffle\(',
        r'random\.uniform\(',
        r'random\.randrange\(',
        r'random\.sample\(',
        r'random\.gauss\(',
        r'random\.expovariate\(',
        r'random\.vonmisesvariate\(',
        r'random\.paretovariate\(',
        r'random\.weibull\(',
        r'random\.betavariate\(',
        r'random\.gammavariate\(',
        r'random\.lognormvariate\(',
        r'random\.normalvariate\(',
        r'random\.triangular\(',
        r'random\.vonmisesvariate\('
    ]

    found = []
    for line_num, line in enumerate(lines, 1):
        for pattern in insecure_patterns:
            matches = re.finditer(pattern, line)
            for match in matches:
                found.append(match.group())
    
    return found

def scan_directory(directory_path: str) -> None:
    """
    Scan all Python files in a directory recursively.
    
    Args:
        directory_path (str): Path to the directory to scan
    """
    insecure_files = []
    
    for root, dirs, files in os.walk(directory_path):
        for file in files:
            if file.endswith('.py'):
                file_path = os.path.join(root, file)
                results = check_weak_random(file_path)
                if results:
                    insecure_files.append((file_path, results))
    
    if insecure_files:
        print("Found insecure random usage in the following files:")
        for file_path, results in insecure_files:
            print(f"\nFile: {file_path}")
            for match_text in results:
                print(f"  {match_text}")
    else:
        print("No insecure random usage found.")

def main():
    """Main function to process command line arguments."""
    if len(sys.argv) < 2 or sys.argv[1] in ['-h', '--help']:
        print("Usage: python3 check_weak_random.py <file_or_directory>")
        print("Example: python3 check_weak_random.py /path/to/code")
        print("")
        print("This tool detects insecure random number generation patterns")
        print("such as random.randint(), random.random(), etc. in Python files.")
        sys.exit(0)
    
    target = sys.argv[1]
    
    if os.path.isfile(target):
        results = check_weak_random(target)
        if results:
            print(f"Found insecure random usage in {target}:")
            for match_text in results:
                print(f"  {match_text}")
        else:
            print(f"No insecure random usage found in {target}")
    elif os.path.isdir(target):
        scan_directory(target)
    else:
        print(f"Error: {target} is not a valid file or directory")
        sys.exit(1)

if __name__ == "__main__":
    main()