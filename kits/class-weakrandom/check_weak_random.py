#!/usr/bin/env python3
"""
Check script for weak random number generation.
This script analyzes Python source files for insecure random function usage.
"""

import sys
import re
import argparse
import os

def check_file_for_weak_rng(filename):
    """
    Check a Python file for weak random number generation usage.
    
    Args:
        filename (str): Path to the Python source file to analyze
        
    Returns:
        list: List of tuples containing (line_number, line_content, issue_description)
    """
    # Define patterns for insecure random functions
    insecure_patterns = [
        r'\brandom\.randint\b',
        r'\brandom\.random\b', 
        r'\brandom\.uniform\b',
        r'\brandom\.choice\b',
        r'\brandom\.shuffle\b',
        r'\brandom\.sample\b',
        r'\brandom\.randrange\b',
        r'\brandint\b',
        r'\brandom\(\)\b',
        r'\brandom\.triangular\b',
        r'\brandom\.betavariate\b',
        r'\brandom\.expovariate\b',
        r'\brandom\.gammavariate\b',
        r'\brandom\.gauss\b',
        r'\brandom\.lognormvariate\b',
        r'\brandom\.normalvariate\b',
        r'\brandom\.vonmisesvariate\b',
        r'\brandom\.weibull\b',
    ]
    
    issues = []
    
    try:
        with open(filename, 'r') as file:
            lines = file.readlines()
            
        # Check each line for weak RNG patterns
        for i, line in enumerate(lines, 1):
            # Look for insecure random functions
            for pattern in insecure_patterns:
                if re.search(pattern, line):
                    issues.append((i, line.strip(), f"Insecure random usage: {pattern}"))
                        
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
        return []
    except Exception as e:
        print(f"Error reading file '{filename}': {e}")
        return []
        
    return issues

def check_directory_for_weak_rng(directory):
    """
    Recursively check a directory for weak RNG usage.
    
    Args:
        directory (str): Path to the directory to analyze
        
    Returns:
        dict: Dictionary mapping filenames to their issues
    """
    results = {}
    
    # Supported file extensions
    supported_extensions = ['.py', '.js', '.sh', '.pl', '.rb', '.php']
    
    for root, dirs, files in os.walk(directory):
        for file in files:
            if any(file.endswith(ext) for ext in supported_extensions):
                filepath = os.path.join(root, file)
                issues = check_file_for_weak_rng(filepath)
                if issues:
                    results[filepath] = issues
    
    return results

def main():
    parser = argparse.ArgumentParser(description='Check for weak random number generation in code.')
    parser.add_argument('path', help='Path to check (file or directory)')
    parser.add_argument('--verbose', '-v', action='store_true', help='Show detailed output')
    
    args = parser.parse_args()
    
    if os.path.isfile(args.path):
        issues = check_file_for_weak_rng(args.path)
        if issues:
            print(f"Found weak RNG usage in {args.path}:")
            for line_num, line_content, description in issues:
                print(f"  Line {line_num}: {description}")
                if args.verbose:
                    print(f"    Content: {line_content}")
        else:
            print(f"No weak RNG usage found in {args.path}")
            
    elif os.path.isdir(args.path):
        results = check_directory_for_weak_rng(args.path)
        if results:
            print(f"Weak RNG usage found in directory {args.path}:")
            total_issues = 0
            for filepath, issues in results.items():
                print(f"  {filepath}:")
                for line_num, line_content, description in issues:
                    print(f"    Line {line_num}: {description}")
                    if args.verbose:
                        print(f"      Content: {line_content}")
                total_issues += len(issues)
            print(f"\nTotal issues found: {total_issues}")
        else:
            print(f"No weak RNG usage found in directory {args.path}")
    else:
        print(f"Error: Path '{args.path}' does not exist.")
        sys.exit(1)

if __name__ == "__main__":
    main()