# Note for Ryan on issue #563 — Azure Trusted Launch vTPM vs the RSA-3072 NV writer key

Not an issue comment — a working note for Ryan: what I verified in the code, and what a
contribution could look like. Issue: https://github.com/shirudo-dev/shirudo/issues/563
(opened by @aledbf, Dec 10/11, 0 comments at time of writing).

## What the reporter says

- On an Azure Trusted Launch VM (`Standard_D2als_v6`, Ubuntu 26.04), `shirudo init` fails
  creating the NV writer key: `tpm: CreatePrimary(NV writer): rc=0x000002c4`
  (`0x2c4` = `TPM_RC_VALUE`), then `init: create TPM RSA-3072 NV writer: Input/output error`.
- `shirudo init --check-only` passed 12/12 first, so the failure only appears as a failed
  `shirudo-initrd.service` on the first enforcing boot.
- On the same VM: `tpm2_testparms rsa2048` passes, `tpm2_testparms rsa3072` fails. An ECC
  P-256 key and the AK template create fine. A nested QEMU guest with swtpm on the same VM
  passes `rsa3072` and runs end to end.

## What I verified in the code (clone at 7c49e29d, main)

The report matches the source exactly:

- `util/tpm.c` (~line 689–730): the writer's primary template is fixed —
  `TPM2_ALG_RSA`, `SHA-256`, `RSASSA`, `keyBits = 3072`, exponent 65537 — and the code
  re-checks the returned public area requires all of it (lines ~721–727), so there is no
  fallback path.
- The `CreatePrimary` error is logged as `tpm: CreatePrimary(NV writer): rc=0x…` and mapped
  to `-EIO` unless it is an auth failure — the same wording the reporter's log shows.
- `util/preflight.c` `check_tpm()` (~line 402) only does `access("/dev/tpmrm0", R_OK|W_OK)`
  (or passes on a TCTI override). It sends no TPM command at all, which is why
  `--check-only` reports 12/12 pass while the actual key creation later fails. The
  reporter's suggestion 1 (a pre-flight `TPM2_TestParms` for the writer template) would
  close exactly this gap: `TPM2_TestParms` is the command that validates a public-area
  template's parameters without creating the key, and it is cheap and side-effect free,
  so it fits the "check-only changes no persistent state" contract documented in
  `Documentation/reference/cli/init.rst`.
- `Documentation/operate/plan/system-requirements.rst` (~line 320) lists "RSA-3072 primary
  keys with RSASSA and SHA-256 in the owner hierarchy" as a requirement but says nothing
  about vTPM implementations that only support RSA-2048 (the Azure Trusted Launch vTPM
  case). A doc note there matches the reporter's suggestion 2.

## What a contribution could be

Difficulty: medium (needs a TPM or swtpm to test against; this container has neither the
kernel nor a TPM, so a patch would be untested here — flag that honestly).

1. **Pre-flight TestParms check** (suggestion 1): in `check_tpm()` (or a new preflight id),
   open the TPM through the same `struct tpm`/ESYS path and run
   `Esys_TestParms` with the writer's exact template. Fail with a clear message
   ("this vTPM does not support the RSA-3072 writer template; see …") so `init
   --check-only` catches it. First step: check how `tpm.c` opens/uses ESYS outside
   `identity_build` and whether `check_tpm` can reuse it; confirm the check stays read-only
   (`TPM2_TestParms` does not create objects).
2. **Docs note** (suggestion 2): one paragraph in `system-requirements.rst` saying some
   cloud vTPMs (Azure Trusted Launch among them) implement only a subset of RSA key
   sizes and the RSA-3072 writer key fails there; point at the symptom (`TPM_RC_VALUE`,
   rc 0x2c4 on CreatePrimary). Easy, testable by the docs CI.
3. Suggestion 3 (ECC P-256 writer) is a real design change — the reporter him/herself notes
   the writer key is bound into the identity map and event log format; skip for now.

## Open questions to ask in a PR comment (if Ryan sends one)

- Is there a supported config knob expected here (e.g. a writer key algorithm choice), or
  should the preflight simply refuse with guidance?
- Does the AK template check (ECC) belong in the same preflight pass? The reporter showed
  the AK creates fine on the same vTPM, so only the RSA writer template is affected.
