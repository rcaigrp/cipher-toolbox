# Design note: architecture coverage for shirudo's target tests

Date: 2026-12-16
Status: draft for Ryan (not submitted to the project)

## The problem, with a concrete example

CI builds on arm64 (native runner, `build.yml` arch job) and runs riscv64 unit
tests under QEMU user emulation, but every target/VM test — the suite that
actually loads programs and attaches them — runs on x86-64 only. Arch-constant
bugs are invisible to that arrangement until someone runs the target suite on
another architecture by hand.

This is not hypothetical. PR #597 (Dec 15) carries a fix by Andrea Lattuada for
a bug in the Rust upatch loader on the `rusting` branch: the loader declared
`O_DIRECTORY` as `0o200000`, the x86-64 value. On arm64, `0o200000` is
`O_DIRECT`, so the loader opened directories with `O_DIRECT`:

- policy-label pattern directories failed with `EINVAL` and labeled nothing;
- `/sys/fs/cgroup` was opened with `O_DIRECT` for cgroup_skb attaches.

Test t3109 failed in the test VM on arm64. As the commit message puts it: "CI
runs the target tests on x86-64 only, where the values agree, so no run had
shown it." The fix takes both flags from the libc crate for the architecture
built. The same class of constant — `O_PATH`, `O_CLOEXEC`, ioctl numbers,
`PF_*`, sign-extension of `mode_t` — recurs in every syscall wrapper.

## What exists today

- `build.yml`: x86-64 build+unit tests on every job; arm64 native build job;
  riscv64 build + unit tests under QEMU user emulation (main pushes only).
- Kernel package builds for x86-64, arm64, riscv64 (`.github/workflows/
  build-kernel-packages.yml`, `build-production-kernel.yml`), so kernels exist
  to test on.
- The VM test bundle (`testing/`) runs the target suites; PR #597's message
  shows a maintainer ran the upatch family in a test VM on arm64 manually
  (114 cases), which is the workaround working, but by hand.
- PR #597's description says "Arch test VM support" was carried from main,
  suggesting VM-side arch plumbing exists in some form (I have not verified
  what it covers; marked uncertain).

## Proposal: a cheap, staged path

Stage 1 — emulated arm64 lane for the functional target suite.
`little-vm-helper` (already used by the CI kernel-obs action) can boot arm64
kernels under QEMU emulation, slowly. Running a *subset* of `testing/functional`
(the load/attach families, the ones where syscall constants matter) nightly on
emulated arm64 would have caught the O_DIRECTORY bug in one night instead of
by a hand run weeks later. Cost: runner minutes; no code change to shirudo
itself, only CI wiring plus a subset list.

Stage 2 — a lint class for the bug pattern. The C side already gets the flags
from libc (userspace `open()` calls in `util/` use `<fcntl.h>`). The risk
concentrates where values are hand-declared: BPF-side code, Rust (until the
`rusting` merge lands, then the Rust loader's own libc discipline), and any
future userspace that must match kernel ABI values. A targeted check — e.g.
Coccinelle rule or clang analyzer query rejecting literal numeric values that
are named syscall flags in hand-rolled wrappers — is cheap where the pattern
is known, and the project already maintains Coccinelle rules.

Stage 3 — periodic real-hardware spot check. GitHub's free arm64 runners are
native; if the target suite can run inside a nested/cloud VM on one, a weekly
run removes emulation's blind spots (timing, device behavior) without paying
for it per-PR.

## Why it matters beyond this bug

The project's security story leans on measured, signed state, and its shields
attach by cgroup/BPF paths that differ subtly per architecture. An arch-specific
silent failure — "labels nothing" is the observed symptom — is the worst kind:
fail-open behavior discovered late. A lane that proves load+attach on a second
architecture converts that class of bug from silent to loud.

## Risks / open questions (for the issue, if Ryan sends it)

- Emulated arm64 VM boots are slow; scope to a subset, nightly, not per-PR.
- I have not audited what "Arch test VM support" (mentioned in #597) already
  covers — the issue should ask, not assume.
- Upstream may prefer fixing at the source (libc-discipline lint) over adding
  lanes; stage 2 is the fallback and they are not exclusive.
## Addendum (2026-12-16, same day)

Checked at main `0f7e523a9`: no file under `Documentation/contribute/testing/`
states which architecture the target/VM tests run on (a plain `grep -i arch`
across that directory finds only unrelated matches — "search", "march" inside
other words, list entries about selector architectures). So the note above
still asks rather than assumes; the "what exists today" section describes CI
workflows, which is where the x86-64-only target-test fact comes from.

Also still true the same day: PR #597 (rusting carry) is open, 69 commits,
366 files, +11,950/−2,272, mergeable but with no review comments yet.
