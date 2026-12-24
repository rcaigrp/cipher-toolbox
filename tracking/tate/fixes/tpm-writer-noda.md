# tpm-writer-noda

**Answers:** issue #582 — "TPM NV-writer key lacks `noDA`, so wrong
recreations can lock the TPM out" (opened 2026-12-13 by aledbf).

## What it fixes

`util/tpm.c` creates the NV writer primary key with
`TPM_WRITER_ATTRS` (`0x00040072` = fixedTPM | fixedParent |
sensitiveDataOrigin | userWithAuth | sign/encrypt). Dictionary-attack
(DA) protection stays on. The key input is not a secret (the docs say so
explicitly in `Documentation/internals/measurement-register.rst`), and
the key has empty authorization, so anyone can recreate the primary with
wrong data. Every failed authorization burns a DA counter, and after
enough of them — the issue reports unorderly VM stops doing it — the TPM
enters lockout and `init` fails until the cooldown expires.

The patch sets `noDA` (`0x00000400`), giving `0x00040472`, the value the
issue's reporter proposes. DA protection on this key guards nothing
secret; with `noDA` set, wrong recreations simply fail instead of
locking the whole TPM.

## Changes

- `util/tpm_wire.h`: `TPM_WRITER_ATTRS` `0x00040072` → `0x00040472`.
  All users (`util/tpm.c` create + compare, `util/tpm_wire.c` public-area
  serialization) pick it up through the constant.
- `Documentation/internals/measurement-register.rst`: new value, `noDA`
  added to the attribute list, plus a short paragraph on why.
- `testing/functional/tpm/t4001-tpm-wire.sh`: expected attribute in the
  `writer-public` vector `0x40072` → `0x40472`.

## How I tested

- Built `testing/helper/test-tpm-wire` (CC=gcc-13, the distro gcc-12
  lacks `-fstrict-flex-arrays=3`) and ran
  `TEST_FILTER='t4001-tpm-wire' sh run-tests.sh functional/tpm`:
  **34/34 ok, exit 0** — including test 1 "the writer public area fixes
  RSA-3072, RSASSA and SHA-256", which encodes the attribute word, so it
  verifies the wire code emits `0x00040472`.
- `sh testing/ci-checks/t0008-check-docs.sh` (18/18 ok) and
  `t0002-check-spdx.sh` (10/10 ok) after the doc edit.
- grep for any other `0x40072`/`0x00040072` in the tree: none left.

## Caveats / what I did NOT verify

- **No live TPM:** this container has no TPM and I did not run a swtpm
  VM test. The full `t4???` register tests (NV indices, init) and a
  real-TPM lockout check would need the project's VM setup; the change
  should be validated there in CI.
- **Migration is not handled.** The writer public area is frozen in the
  identity map and its name covers the attributes. A machine that ran
  `init` with the old `0x00040072` will see the attribute compare in
  `tpm.c` fail after this change until it re-inits (identity map
  rebuilt). I did not check whether re-init is safe/needed for existing
  deployments or whether the maintainers want a migration path; that is
  the main open question for the PR.
- `tpm.c`'s strict `objectAttributes != TPM_WRITER_ATTRS` compare against
  a TPM that might add its own bits (e.g. orderly) could reject some
  hardware; a mask-based compare (`(p->objectAttributes & ~TPM_WRITER_ATTRS)`)
  might be more robust, but I left it as-is to keep the patch minimal.

Branch: `fix/tpm-writer-noda` on top of `main` (`ef358ff1`), commit
`45063a19`. Draft only — never sent to the project.