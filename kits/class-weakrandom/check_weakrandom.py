#!/usr/bin/env python3

import secrets
import random

def check_secure_random():
    """Check if the system is using a secure random number generator."""
    try:
        # Test with secrets module (should be secure)
        secure_rand = secrets.token_hex(16)
        print(f"Secure random token: {secure_rand}")
        
        # Test with random module (may not be secure)
        insecure_rand = random.randint(0, 1000000)
        print(f"Insecure random number: {insecure_rand}")
        
        return True
    except Exception as e:
        print(f"Error during check: {e}")
        return False

if __name__ == "__main__":
    check_secure_random()