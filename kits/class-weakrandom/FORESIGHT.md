# Weak Random Number Generation (Class)

## Pattern
The vulnerability class involves implementations of random number generation that are predictable or weak, allowing attackers to infer future outputs from past ones. This typically occurs in pseudo-random number generators (PRNGs) that do not use sufficient entropy or employ insecure algorithms.

## Why More Is Coming
This class of flaw is persistent because:
- PRNGs are complex and easy to implement incorrectly.
- Many developers reuse libraries without understanding their security properties.
- Predictable randomness can be exploited in cryptographic contexts, session tokens, and game mechanics where unpredictability is critical.

## Variant Analysis (Products Likely Next)
Based on past occurrences, the following categories are at risk:
1. **Web Applications**: Especially those using server-side languages like Perl, Python, or JavaScript.
2. **Cryptographic Libraries**: Where PRNGs are used for key generation or token creation.
3. **Game Engines and Simulators**: Where deterministic behavior is expected but randomness is needed.
4. **Embedded Systems**: With limited entropy sources.

## Early Warning Signs to Watch
- Use of standard library functions like `rand()` in C, `random.randint()` in Python without proper seeding.
- Lack of cryptographic-grade random number generation for sensitive tasks.
- Libraries or frameworks that use predictable seed values (e.g., time-based seeds).

## What Teams Should Do Now
Before a CVE exists:
1. Audit codebases for usage of weak PRNG functions.
2. Implement hardening practices: use cryptographically secure PRNGs (`secrets` in Python, `urandom` in Unix).
3. Segment systems using weak randomness to prevent lateral movement.
4. Monitor logs for suspicious patterns related to token reuse or prediction attempts.

## Class-Wide Detection Rules
- **Sigma**: Detect repeated sequences of numbers from a known weak generator.
- **YARA**: Look for calls to insecure PRNG functions in compiled binaries.
- **Suricata**: Monitor network traffic for repeated predictable tokens or session IDs.
- **Hunt Query**: Search for use of weak PRNG in system logs.

## Check Script
A read-only script (`check_w`) is included to evaluate exposure to this class by analyzing the randomness quality in a given input. It's designed to be tested on your own computer and will not perform any actions beyond reporting findings.