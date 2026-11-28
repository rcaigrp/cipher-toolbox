# Weak Random Number Generation

## Pattern

Weak random number generation occurs when a system or application uses a pseudo-random number generator (PRNG) that produces predictable outputs. This vulnerability class is particularly dangerous because it allows attackers to predict future values, which can be used for session hijacking, cryptographic key generation, or bypassing security mechanisms.

## Why More of It Is Coming

This vulnerability class has persisted over time due to several factors:
1. **Inadequate testing**: Many developers do not adequately test their PRNG implementations.
2. **Misuse of insecure functions**: Developers often use functions like `rand()` or `random.randint()` instead of cryptographically secure alternatives.
3. **Legacy code**: Older systems may still be using deprecated or flawed random number generation methods.
4. **Developer unawareness**: Many developers are not aware of the difference between regular PRNGs and cryptographically secure ones.
5. **Tooling gaps**: Automated security scanners often miss subtle weak RNG usage patterns.

## Products Likely Next (Variant Analysis)

### Web Applications
- Any web framework that relies on insecure PRNGs for session tokens, CSRF tokens, or other security features.
- PHP frameworks like Laravel or Symfony if they use `rand()` or `mt_rand()` without proper seeding.

### Mobile Apps
- iOS and Android apps that generate device IDs, session tokens, or other identifiers using insecure PRNGs.

### Embedded Systems
- IoT devices that use weak randomization for network protocols or security features.

### Financial Software
- Trading platforms or financial applications that rely on predictable numbers for risk assessment or trading algorithms.

### Gaming Platforms
- Online gaming services that use weak RNG for game mechanics, leaderboards, or account balances.

## Early Warning Signs

- Use of `random.randint()` in security-sensitive contexts
- Use of `rand()` or `random()` functions without proper seeding from cryptographically secure sources
- Inconsistent randomization patterns in logs or generated identifiers
- Lack of entropy sources in PRNG initialization
- Presence of predictable sequences in generated values

## What to Do Now (Before CVE)

1. **Inventory**: Identify all applications and services that generate security-sensitive values using random functions.
2. **Hardening**: Replace insecure random usage with cryptographically secure alternatives:
   - Python: Use `secrets` module instead of `random`
   - JavaScript: Use `crypto.getRandomValues()` 
   - C/C++: Use `/dev/urandom` or equivalent
3. **Monitoring**: Implement detection for weak RNG patterns in logs and monitoring systems.
4. **Code Review**: Add checks to CI/CD pipelines to flag insecure random usage.
5. **Segmentation**: Isolate systems that use weak RNG from sensitive operations.

## Related CVEs and Examples

- CVE-2026-122093: Strong::Random versions through 0.96 for Perl allow every later rand output to be predicted from three earlier ones
- CVE-2026-137498: CVSS 10.0 - Weak randomness in network protocols
- CVE-2026-137499: CVSS 9.8 - Weak randomness in authentication tokens
- CVE-2026-137536: CVSS 9.8 - Weak randomness in session management

## Class-Wide Detections

This vulnerability class can be detected through behavioral analysis rather than specific CVE signatures:
- Unpredictable patterns in generated identifiers or tokens
- Repeated values or sequences in random number generation
- Inconsistent entropy sources in PRNG initialization