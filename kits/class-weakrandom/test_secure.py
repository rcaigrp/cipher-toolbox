import secrets

# Secure random usage - should NOT be detected
def secure_random_func():
    return secrets.token_hex(16)

def another_secure_func():
    return secrets.randbelow(100)