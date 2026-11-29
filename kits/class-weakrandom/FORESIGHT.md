# Weak Random Number Generation (Class)

## Pattern

Weak random number generation occurs when applications or libraries use predictable or insufficiently random sources for generating cryptographic keys, tokens, session identifiers, or other security-sensitive values. This vulnerability class stems from improper implementation of randomness, often due to:

- Using a cryptographically weak random number generator (e.g., `rand()` in C, Python's `random` module)
- Using predictable seeds (e.g., time-based or process ID-based seeding)
- Not properly seeding the random number generator
- Using libraries with known weaknesses in their random generation functions

## Why More of This Is Coming

Randomness is a core requirement for security. As systems grow more complex and applications rely more heavily on cryptographic randomness, the chance of implementation errors increases. Many developers use standard libraries without understanding the underlying security implications.

This class is especially common in:
- Embedded systems with limited entropy sources
- Legacy systems not updated to use secure random generators
- Applications that do not perform proper entropy collection or seeding

## Variant Analysis

Products likely to be affected by this class include:

1. **Web Applications** (PHP, Python, Ruby, Node.js) using weak RNG for session IDs, CSRF tokens, or password reset links.
2. **Mobile Apps** (iOS/Android) that use insecure random functions for generating keys or identifiers.
3. **Network Appliances** (routers, switches, firewalls) with embedded firmware that generate security keys or MAC addresses.
4. **IoT Devices** that rely on weak randomness for device identification or encryption.
5. **Game Engines** and other software that generate random numbers for gameplay logic or security.

## Early Warning Signs

- Use of `random.randint()` in Python without `secrets` module
- Use of `Math.random()` in JavaScript without a cryptographically secure alternative
- Lack of entropy collection in embedded systems
- Unusual patterns in logs related to repeated session IDs or predictable tokens

## What Teams Should Do Now

1. **Inventory and Review**: Identify applications using weak random functions.
2. **Hardening**: Replace insecure RNG functions with secure alternatives (e.g., `secrets` module in Python).
3. **Monitoring**: Implement detection for patterns of repeated or predictable values in security-sensitive fields.
4. **Segmentation**: Isolate systems that generate sensitive data using weak randomness.

## Class-Wide Detections

- **Sigma Rule**: Detect repeated or predictable session IDs or tokens in logs
- **YARA Rule**: Look for insecure RNG usage in source code (e.g., `random()` calls)
- **Hunt Query**: Search logs for predictable patterns in tokens or identifiers

## Check Script

A read-only check script is provided to test if the current environment uses secure random functions.
