import random
import secrets

# Weak random usage - should be detected
def weak_random_func():
    return random.random()

def another_weak_func():
    return random.randint(1, 10)

# Secure random usage - should NOT be detected
def secure_random_func():
    return secrets.token_hex(16)

def another_secure_func():
    return secrets.randbelow(100)