# Design note draft for #574 — NV writer key: ECC P-256

Draft for Ryan to consider posting on https://github.com/shirudo-dev/shirudo/issues/574
after a maintainer green-light (the thread agreed on 2026-12-15/2026-12-20
that the writer key should move to ECC P-256 per #262/#47; no
implementation has landed as of 2026-12-21). Facts below verified in the
local clone at `e2f76985d`.

---

## Why the change touches more than the template

The writer key is the TPM signing key for every record Shirudo writes
(the event log, the identity chain, NV evidence). Today it is hardcoded
RSA-3072 in two places that must agree byte for byte:

- `util/tpm.c` `tpm_writer_primary()`: `p->type = TPM2_ALG_RSA`,
  `rsaDetail.keyBits = 3072`, exponent 65537, `unique.rsa` seeded with
  the digest seed.
- `util/tpm_wire.c` `tpm_writer_public()`: hand-marshals the expected
  public area (`TPM_ALG_RSA`, RSASSA, keyBits 3072, exponent, then the
  modulus) into a fixed `TPM_NV_RSA_PUBLIC_AREA_LEN = 24 + 384` buffer,
  compared against the TPM's returned area in
  `tpm_writer_primary()` (`tpm_writer_public` result vs `public_area`,
  error "TPM writer public key differs from the expected key").

An ECC P-256 public area is a different shape (curve, kdf, ECDSA scheme,
x/y point), so the fixed-area comparison and every constant sized for a
384-byte modulus have to move together.

## Inventory of fixed-width users of the writer public (from grep)

- `include/shirudo/tpm.h`: `TPM_NV_RSA_BYTES 384`,
  `TPM_NV_RSA_PUBLIC_AREA_LEN (24 + 384)`.
- Fixed arrays sized `TPM_NV_RSA_BYTES`: `util/chain.h` (chain record
  `writer_public`), `util/eventlog.h`, `util/identity.h`
  (`nv_writer_public`, with the high-bit check in `util/nv_writer.c`),
  `util/tpm_internal.h`, `util/nv_writer.h`, `util/tpm.h` prototypes,
  and locals in `util/attest.c` (incl. a
  `2 * TPM_NV_RSA_BYTES + 1` hex string) and `util/eventlog.c` (same hex
  size).
- `util/tpm_wire.h`: `tpm_writer_public()`, `tpm_policy_signed()`,
  `tpm_register_policy_final()` all take
  `const __u8 writer_public[TPM_NV_RSA_BYTES]`.
- Policy digests: `tpm_policy_signed()` hashes the writer public area,
  and the NV policy reference string is `TPM_NV_POLICY_REF
  "shirudo-nv-writer-v1"` — the "v1" suggests the policy layout is
  versioned, so a key-type change likely wants a v2 policy or a
  migration story for already-provisioned machines.

## Precedent in the tree (this is the easy part)

The evidence-key parser already speaks ECC: `util/tpm_wire.c`
`tpm_public_parse()` handles `TPM_ALG_ECC` with x/y points and rejects
any curve other than P-384 (`-EPROTONOSUPPORT`, deliberately: the comment
says taking the size from the curve "more than doubles" the tpm-public
proof's formula), and there is an `ecdsa_p384_verify()` used by
`tpm_attest_verify()`. A recent commit even renamed a throwaway test key
to P-384 ("testing: make the throwaway EC keys P-384"). So:

- A P-256 writer would be the first non-P-384 curve in `tpm_public_parse`
  if the writer's key ever flows through that parser — the design note
  should say explicitly whether the writer public area and the evidence
  public parser are kept separate (they are, today: the writer area is
  compared raw, not parsed).
- Signature verification of writer-signed records: wherever the writer's
  RSASSA-SHA-256 signatures are verified off-TPM (the wire layer), that
  path needs an ECDSA-P256-SHA-256 verifier. P-256 + SHA-256 keeps the
  same digest size, so event/chain hash chaining itself is untouched.

## Suggested shape (for maintainer comment)

1. New constants `TPM_NV_WRITER_PUBLIC_AREA_LEN` (or a tagged area)
   instead of `TPM_NV_RSA_*`; keep the old name as an alias or rename
   treewide (the project has done "treewide:" renames before, e.g.
   dropping the `shirudo_` prefix).
2. `tpm_writer_primary()`: build the P-256 template
   (ECDSA/SHA-256, symmetric NULL, curve NIST P-256, `unique.x/y` from
   the seed the same way RSA seeds `unique.rsa`), and compare against a
   marshaled expected area the same size as today's 408-byte buffer
   (P-256 area is smaller) — or compare parsed fields to avoid the
   hand-marshaling.
3. Versioning: bump `shirudo-nv-writer-v1` to a v2 policy digest input
   (or include the key type in the hashed area, which it already does —
   the area bytes are hashed, so a different key shape already changes
   the digest; what needs deciding is what happens to an existing
   provisioned writer: refuse, or re-provision).
4. Migration: machines with an existing RSA-3072 writer NV index — the
   frozen-modulus comment in `tpm_writer_primary()` says a replacement
   under a different owner seed is refused, so the note should propose
   the operator path (re-init? keep both?).
5. Tests: `testing/helper/test-nv-writer.c` and `test-nv-cphash.c`
   exist; a P-256 unit test and an Azure-vTPM check belong with the
   patch. Neither `nv_writer.c` nor `util/preflight.c` has a unit test
   file today (verified: no `testing/unit/preflight.c`,
   no `testing/unit/nv_writer.c`), which is where both #574 halves live.

## Open questions to ask in the thread

- P-256 (128-bit strength, the #574 proposal) vs P-384 (the tree's
  existing curve, already parsed and verified, SHA-384 name)? The
  evidence parser's P-384-only stance suggests the maintainers may
  prefer P-384 for uniformity; that trades ~20 bits of strength for one
  curve everywhere.
- Does the writer key change require re-attestation of the identity
  chain (the chain records embed `writer_public`)?