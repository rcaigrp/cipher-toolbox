<!-- dive, 2026-12-11 02:50 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · PQC readiness — NSA post-quantum advisory (as reported) and Rapid7 VM crypto inventory**

**Sourcing caveat, stated plainly.** This is a Rapid7 product post, not a primary source. I have not been given the NSA advisory text (“Immediate Actions to Push Toward Post-Quantum”), and the article supplied here is truncated. The advisory’s exact wording, scope, and any parameters or deadlines are unknown from the material provided. No CVE ID is associated with this item; the material does not provide CVE-specific scoring or exploitation information.

### What it is
Two things bundled together:

1. **A policy signal.** Per the post, NSA has called on owners, operators and vendors of National Security Systems (NSS, as defined in NIST SP 800-59) to accelerate their PQC transition and identify where current cryptographic dependencies create longer-term exposure. The post says the guidance emphasizes systems protecting long-term-confidential data, supporting mission-critical functions, internet-facing, or widely depended on across the environment. It also highlights quantum-resistant firmware signatures and hardware roots of trust, where crypto choices may be hard or impossible to change after acquisition. The post cites NIST IR 8547 for a transition path in which current and post-quantum algorithms coexist for a period. Specific deadlines and algorithm requirements are not established by the supplied excerpt.

2. **A vendor capability announcement.** Rapid7 Vulnerability Management collects cryptographic data from scans, including supported protocol versions, cipher suites, certificate information, and key exchange data. Per the post, since Scan Engine 8.48.0 it reports TLS 1.3 named groups supported by scanned endpoints in asset service details. The post also describes checks that flag TLS and SSH services with no post-quantum key exchange or weak keys, with remediation guidance, during normal unauthenticated network scans.

This is not presented as a vulnerability disclosure. The excerpt describes no flaw, patch, or exploit.

### Attack vector & preconditions
No attack vector in the CVE sense is described. The threat model is **harvest-now-decrypt-later**: collect encrypted data now with the expectation that it could be decrypted later by a cryptanalytically relevant quantum computer (CRQC). The post says NSA guidance notes adversaries are already collecting encrypted information on that expectation. It gives no actors, volumes, indicators, targets, or campaigns, so specific activity cannot be verified from this material.

The described risk applies where data must remain confidential longer than the cryptography protecting it, an adversary can collect the ciphertext, and a capable CRQC becomes available later. This is not an authentication or user-interaction vulnerability described in the excerpt.

### Who is exposed
Not product versions, but data and systems:

- Long-term-confidential data protected by cryptography that will need to transition.
- Signature-dependent trust, including software integrity, authentication, and certificates. The post says migration has two tracks—key establishment and digital signatures—and describes signature migration as urgent. It does not rank one track above the other.
- Systems with firmware signatures or hardware roots of trust, where cryptographic choices may be difficult or impossible to change after acquisition.

For Rapid7 customers, the post describes added reporting and checks. It does not establish any individual customer’s actual exposure or readiness.

### Exploitation status
The item supplies no CVE ID, exploit, PoC, indicators, or specific campaign evidence. The post reports that adversaries are collecting encrypted information in anticipation of future decryption, but the supplied excerpt does not independently corroborate that claim. Harvest-now-decrypt-later describes collection for possible future decryption, rather than exploitation of a software defect.

### Vendor / company response
- **Rapid7**: the post describes visibility features, including Scan Engine 8.48.0 reporting TLS 1.3 named groups, checks for TLS and SSH services lacking post-quantum key exchange or using weak keys, and cryptographic data alongside asset criticality and exposure for prioritization. The excerpt is truncated before the article ends, so further capabilities or caveats cannot be confirmed from the supplied text.
- **NSA**: represented here only through Rapid7’s paraphrase; the advisory itself was not provided.
- **Unknown from the supplied material**: advisory text and full scope, specific deadlines, algorithm requirements, and any details in the truncated closing section.

### Detection
There is no incident to detect. Based on the supplied excerpt, teams can use the described Rapid7 scan data and checks to identify TLS 1.3 named groups, TLS and SSH services without post-quantum key exchange, and weak keys, then prioritize findings using asset criticality and exposure. The excerpt does not provide enough detail to specify additional export workflows, host-level policy checks, or other detection procedures.
