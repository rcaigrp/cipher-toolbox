# Issue #543: SLH-DSA / LMS-HSS beefile signatures — scoping notes

Analysis only; nothing sent. Read on Dec 8, 2026 (origin/main ebf1751).

## Where ML-DSA-87 is hard-coded today

The trust root is a single algorithm, enforced in several layers so no
caller can opt out by skipping a check:

- `util/crypto_openssl.c:329` `cert_is_mldsa87()` — `EVP_PKEY_is_a(pub, "ML-DSA-87")`.
- `util/crypto_openssl.c:425` `verify_detached()` — returns `-EKEYREJECTED`
  unless the cert is ML-DSA-87, before CMS_verify; comment at line ~423 says
  this is deliberate ("no caller can take one by leaving a check out").
- `util/keys.c:107-133` `keys_cert_require_mldsa87()` / `keys_require_mldsa87()`
  — error text: "shirudo accepts only ML-DSA-87". Callers: `tools/shirudo-build/vouch.c`
  (176, 253), `builtin-bpm.c` (1481, 2867), `builtin-keys.c` (646),
  `testing/unit/keys.c`.
- The CMS size comment in `tools/shirudo-build/package.c:48` assumes
  "detached CMS over an ML-DSA-87 signature is about 5 KiB".
- Docs: `Documentation/reference/formats/beefile.rst`, `bpm-formats.rst`,
  `upatch-format.rst` describe the signature scheme.
- Tests: `testing/unit/crypto_openssl.c`, `bpm_package.c`, `keys.c`,
  `testing/helper/test-signed-load.c`.

## What adding SLH-DSA / LMS-HSS would touch

1. Algorithm tag in the beefile/package header or a signer-info OID path —
   the format doc (`beefile.rst`) needs a versioned extension, old artifacts
   must keep verifying as ML-DSA-87.
2. `verify_detached()` becomes a dispatch on the cert's key algorithm; the
   "only ML-DSA-87" guard turns into an allow-list with per-algorithm size
   bounds.
3. OpenSSL support: SLH-DSA ships in stock OpenSSL 3.5+ (ML-KEM era);
   LMS/HSS is NOT in stock OpenSSL — it would need an external provider or
   library, which is a supply-chain and licensing decision, not just code.
4. Size/bound rework: SLH-DSA public keys and signatures are large
   (SPHS ~7.9 KiB sigs, FSSS ~8-17 KiB; pubkeys ~64-128 B), so every fixed
   buffer sized for ~5 KiB CMS blobs (package.c comment and friends) needs
   resizing; stateful LMS additionally needs signature-state storage, which
   fights stateless fleet verification — the honest design question the
   maintainer will ask first.

## Difficulty

Medium-hard, mostly design: algorithm allow-list + format extension is the
easy half; LMS state management and OpenSSL-provider dependency are the
hard half. SLH-DSA alone (stateless, in OpenSSL 3.5) is the tractable slice.

## First step if Ryan wants to draft a reply

Comment on #543 proposing SLH-DSA-first: OpenSSL 3.5+ has it built in, so a
SLH-DSA signer type is ~allow-list + format tag + tests; ask whether LMS
state handling is expected in shirudo or delegated to the fleet's updater.
(Draft for Ryan to send himself; not sent.)