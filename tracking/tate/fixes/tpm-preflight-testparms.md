# tpm-preflight-testparms.patch — a pre-flight check for the NV writer key's template

## What it fixes

Issue #574 (init fails on Azure vTPMs: the NV writer key is RSA-3072;
Azure's vTPM supports only RSA-2048), and the related #563/#575 family.
Today `util/preflight.c` `check_tpm()` only proves `/dev/tpmrm0`
answers (or a TCTI override is set). A TPM can answer everything and
still refuse the NV writer's exact template — Azure's vTPM (firmware
0x20200312) refuses RSA-3072 — so `shirudo init` passes the pre-flight
clean and then fails at `CreatePrimary(NV writer)` in the first
enforcing phase, after init has already run most of its work. The
failure arrives far from its cause.

## What the patch does

- `util/tpm.c`: new `tpm_writer_template_ok()` — `Esys_TestParms()`
  with exactly the parameters `tpm_writer_primary()` builds (RSA-3072,
  RSASSA-SHA256, symmetric NULL, exponent 65537). No session and no
  hierarchy needed. Returns `-EOPNOTSUPP` when the TPM itself answers
  the refusal (TSS2 layer 0 rc, e.g. 0xa "value is bad"), and a
  transport-classified errno otherwise, so "the TPM refuses" is told
  from "TestParms never reached the TPM".
- `util/preflight.c`: new check `tpm_writer_template` after
  `tpm2_reachable`. Skips (ok) when the TPM session cannot start —
  `tpm2_reachable` has already failed in that case. Fails with a message
  naming the template and the rc, and saying init would fail at
  `CreatePrimary(NV writer)`.
- `util/tpm.h`, `util/preflight.h`: the two new declarations / enum slot.

`tpm_open_quiet()` already existed in `util/tpm.h`; the patch adds only
`tpm_writer_template_ok()`.

## How it was tested

- Builds clean with the project's own Makefile (`make shirudo`; the
  container's gcc 12.2 needs the usual local toolchain tweak for
  `-fstrict-flex-arrays=3`, applied only in the working tree, not in the
  patch).
- `make -C testing unit`: all suites pass, exit 0, no "not ok" lines.
  Re-verified 2026-12-20 against clean main (ae81e2cef): both patches
  apply with plain `git apply`, the touched objects build with
  `make -f Makefile.shirudo CC=gcc-13` rc=0 (no warnings under
  -Werror), and all 63 built unit-test programs pass
  (`build/unit/tpm` 12/12, pass=63 fail=0).
- Not run against a real or software TPM: this container has no
  `/dev/tpmrm0`, and no swtpm here (see drafts/2026-12-06-issue-527 for
  the swtpm attempt). The failure behaviour was read from the code
  (`Esys_TestParms` semantics: layer-0 rc for a refused parameter,
  transport errors otherwise); a test VM run against swtpm would be the
  right next step before filing.

## Caveats

- `Esys_TestParms` tests parameter *combinations*, so it is a good proxy
  for "the writer key can be created", but it is not literally
  `CreatePrimary`: an exotic TPM could in principle pass TestParms and
  still refuse the full template. Fine as a pre-flight signal; the
  failure message says so ("would fail at CreatePrimary").
- If a future release moves the writer key to RSA-2048 or ECC, the
  template in `tpm_writer_template_ok()` must move with it — the patch
  comment says exactly which function it mirrors.

## The issue it answers

https://github.com/shirudo-dev/shirudo/issues/574 — and the opening
sketched in drafts/2026-12-11-issue-563-azure-tpm-preflight.md.

Companion patch: `docs-preflight-writer-template.patch` adds the new
check to the four doc pages that enumerate the pre-flight checks
(they would otherwise say "13 checks" when the binary prints 14).