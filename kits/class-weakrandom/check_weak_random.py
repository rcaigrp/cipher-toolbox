import os
import re

def check_weak_random(file_path):
    with open(file_path, 'r') as f:
        content = f.read()
    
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

if __name__ == "__main__":
    # Example usage
    files_to_check = [os.path.join(os.getcwd(), "test.py")]
    for file_path in files_to_check:
        results = check_weak_random(file_path)
        if results:
            print(f"Found insecure random usage in {file_path}:")
            for match in results:
                print(f"  - {match}")
        else:
            print(f"No insecure random usage found in {file_path}")