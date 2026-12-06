# Foresight: AI-discovered flaws in classical & modern cryptography ("crypto armor")

## Pattern
Anthropic and OpenAI (Dec 2026) confirmed that AI/early frontier models found flaws in RSA/ECDSA-family cryptography and PQC-related code — exactly the class security teams assume is most mature. The pattern: cryptographic implementations and protocols that have stood "forever" are still being probed for subtle bugs (edge cases in parsing, validation, constant-time concerns, protocol composition).

## Why more is coming
- AI-assisted crypto review is now cheap and repeatable (both frontier labs + ZDI-style programs).
- PQC migration (NIST-standardised but young) widens the attack surface.
- Legacy stacks (TLS, X.509, HSMs, PKCS#11, OpenSSL-derived libs) keep running for decades — the same implementation bugs recur in every product that vendors them.

## Variant analysis — where else the same flaw likely lives (confidence)
High confidence: TLS libraries and cert validation (OpenSSL/BoringSSL/NSS forks), X.509/ASN.1 parsers, certificate-transparency verification, PKI/HSM product firmware, signed-firmware/code-signing paths.
Medium: JWT/JWS libraries (algorithm confusion), HPKE/MLS, WebAuthn, PQC libraries (Kyber/ML-KEM reference implementations), cryptographic randomness/RNG glue, embedded sensor firmware crypto.
Lower: hardware accelerators and firmware SDKs (less transparent, less AI-reviewed but equally brittle).

## Early-warning signs to watch
- Anthropic/OpenAI/ZDI public disclosures and ZDI "upcoming" advisories for crypto products.
- Release-note line items like "security fixes in signature verification / key handling" with no CVE.
- Audit-firm or researcher writeups of "why X broke" for previously-trusted libraries.
- Silent cryptographic-agility migrations and algorithm deprecations (e.g., Chrome moving against ECDSA P-256 CA certs) — early warning of deprecation.

## What a team should do NOW
1. Inventory all TLS/PKI/code-signing/JWT/PQC dependencies with pinned versions (SBOM).
2. Require crypto-agility: ability to rotate algorithms (RSA→ECDSA→ML-KEM) without redeploy.
3. Enforce cert-chain and signature verification policy; reject algorithm-confusion modes.
4. Monitor CISA KEV + ZDI upcoming for class-wide crypto advisories; subscribe to NVD + release feeds.
5. Keep critical crypto paths out of custom hand-rolled code — use audited libraries, not re-implementations.
6. Add CI linting that flags hand-rolled RNG/nonce/timestamp logic and non-constant-time comparisons.

## Class-wide detection idea
Behaviours: failed signature verification storms, unexpected algorithm negotiation failures, repeated cert-validation errors, unexpected RNG fallbacks. SIEM/hunt: correlation of repeated crypto-verification errors by source/client.
