# Issue #532 draft — Hold nginx to post-quantum TLS: include the BUILD ID mismatch error

**Status:** draft, for Ryan to review and send himself. Nothing was sent.

**Issue:** #532 — "docs: Hold nginx to post-quantum TLS — Include Error Message when BUILD ID and libssl.so.3 Differ"
**Doc:** `Documentation/start/guides/post-quantum-tls.rst` (added in f852db1, Dec 4)

## Problem

The guide (step 1, "Build the package for the target's libssl") tells the operator to
read the target's `libssl.so.3` Build ID and ``readelf`` it, then copy the library to the
operator host. It says the offsets in `tls-pqc-kex.bpf.c` belong to that build and that
the builder cannot tell they are wrong. Without `--uprobe-file`, the builder reads the
operator host's own `libssl.so.3`, and a target refuses the load with `binary_mismatch`.

The guide never shows the actual error text the operator sees, or the exact stderr
message the builder prints when the target's build differs from the one the package was
built against. A new operator who copies the wrong `libssl.so.3` cannot recognize the
failure.

## Proposed change (doc-only)

In `post-quantum-tls.rst`, after the `--uprobe-file` step and the `binary_mismatch`
sentence (currently around line 175-180), add a short note showing the expected error:

> If the library copied is not the target's build (wrong `libssl.so.3`, or the target
> was updated), the builder's `--uprobe-file` check reports the recorded GNU build ID
> of the package versus the build ID of the file it is given, and the load on the
> target fails with `binary_mismatch`. The message names both IDs — verify the two
> IDs match before signing and pushing.

A matching line for the `binary_mismatch` failure category in
`Documentation/reference/failure-categories.rst` (line ~193) could cross-link the guide.

**Caveats:** the exact `binary_mismatch` text and the exact `--uprobe-file` stderr
message should be confirmed against the actual builder output (the reference pages
mention the failure category but the exact wording must be read from code or a real
run). This draft is a proposal, not a verified patch.

## First step if Ryan wants to send it

Read `tools/shirudo-build/package.c` (`--uprobe-file` path) and `builtin-upatch.c` /
`Documentation/reference/cli/build.rst` for the exact error strings, then confirm the
message in the doc against a real run on the quickstart VM if available.
