# Note for Ryan on #589 (Proofs red), PR #667/#668, and the four failing bpm-tree proofs

Working note, not an issue comment. Facts verified 2026-12-21 via the
GitHub API and the local clone (main at `e2f76985d`).

**Update 2026-12-21 evening**: #667 merged as `6ebccae14`+`707d8c70b`
(#666/#668 merged as `c599c8904`), so the "PR open, unmerged" statements
below are historical. One correction: the branch's checks were NOT all
green — utaal dispatched the Proofs workflow on head `d48208c63` and
CBMC (4) failed; the remaining hole is PR #670 ("proofs: fit the
two-segment tree sync walk within the CI cap"). See NOTES.md.

## What changed since 2026-12-19

The 2026-12-19 push (`5e972709d`..`ae81e2cef`) landed the config-upatch /
app-sandbox slot series, including `e96d773ed` ("bpm: build config
upatches and install them after their base"), which changed
`builtin-bpm.c` and the bpm-tree proof harnesses. That commit is what
broke the proofs:

- Verified by ancestry: `3ce0330b4` (last known pass), `2a860bebd`
  (2026-12-18) and `5e972709d` (Dec 19 02:38) do NOT contain `e96d773ed`;
  `ae81e2cef` (Dec 19 20:37) does. The #589 bot only reported failures
  from the `ae81e2cef` run onward (Dec 20 10:05 UTC comment).
- #589 bot still reports CBMC (1), (3), (4), (5) failing daily through
  2026-12-21 (7 comments total, none from humans).

## The fix already exists as PR #667 (open, green, unmerged)

Branch `pr/brb/tree-skip-reason` (Martynas Pumputis), two commits,
+78/−47, `mergeable_state: clean`:

1. `e1aaca3d2` "bpm: stop tree recovery when the skip reason cannot read
   the artifact" — the direct #589 fix: since `e96d773ed`,
   `tree_artifact_path()` refuses the layer digest of a skipped add,
   `tree_skip_reason()` fell back to "skipped: module not loaded", and
   `tree_recover_pending()` wrote status/tree state and dropped the
   pending record anyway. The patch returns the error and takes the
   reason before recording the outcome. It also updates
   `bpm-tree-sync-model.c` (+33/−... lines), `proof-coverage.rst`,
   `failure-categories.rst`, `upatch-tree.rst`.
2. `d48208c63` "bpm: keep a skipped add pending when its artifact cannot
   be read" — behavior follow-up.

Checks on `e1aaca3d2` at query time: CBMC (2), (3), (5), (6), (8) all
success; (1), (4), (7) in progress; Lean4 success. So the fix works for
at least the shards that had been red — this is real evidence, not a
guess.

Note on the failing set: my Dec 18/20 analysis (four proofs:
bpm-tree-sync-walk, bpm-tree-sync-pending, bpm-tree-recovery-model, plus
the -DLEN=1/2 resource failures) predates `e96d773ed`; the current red
set traces to that commit. The harnesses named in the PR's assertion
messages (`bpm-tree-sync-model`, `bpm-tree-sync-pending`,
`bpm-tree-recovery-model`) all still exist under
`testing/proofs/cbmc/` on main — no rename.

**Status of my known-red draft** (`2026-12-18-issue-589-640-known-red.md`):
the "docs paragraph for known-red proofs" idea is now moot — a real fix
is in review, and it even updates the three doc pages that describe the
recovery behavior. If #667 merges, nothing to draft. If it stalls for
another week, the paragraph idea revives, updated to name `e96d773ed` as
the trigger.

## #666 / PR #668 (afl-fuzz)

Issue #666 (2026-12-21): `afl-fuzz` job fails; the bpm-info crash left no
input behind. PR #668 (1 commit, `mergeable_state: unstable`, checks
running at query time): `testing/fuzz/afl.sh` copied queue/crash files
with `cp`, preserving AFL++'s 0600 mode; the runner user could not read
the copies, so no corpus was saved and no crash input uploaded. Fix:
`install -m 0644`. Small, contained, correct on reading — nothing for us
to add.

## #669 (Sanitizers, opened 2026-12-21)

Failed job is `libFuzzer` at `e2f76985d` (today's only main commit — the
riscv64 fake-JVM CI change, which touches only test helpers/workflows,
not fuzz targets). No comments yet, no linked PR. I have no run
evidence beyond the issue text and could not fetch Actions logs (not
authenticated). **Open question for next check-in**: whether #669 is a
real fuzz regression or flake, and whether anyone opens a fix.

## Other main activity worth noting (Dec 19–21)

- `af91c3326` "rust: dual-license the BPF program code" — the dual
  BSD/GPL licensing for the Rust BPF workspace is now on main, with
  `ec6fbd76f` "rust: document BPF program API rules". This closes a
  question I tracked since November.
- `ae81e2cef` app-sandbox slot series (slots per application, config
  upatches loaded after their base) — the config-upatch work I noted.
- PR #533 ("upatch: replace a function or a shared library from a signed
  upatch", branch `pr/jolsa/replace`) grew to 24 commits with docs and
  tests for `--replace-lib`/`--replace-func`, `mergeable: clean` as of
  2026-12-21. Still 0 review comments.

## Bottom line for contribution plans

- Do NOT duplicate #667 or #668. The CI-red queue is being handled by
  core maintainers within a day, which is healthy.
- The #574 pre-flight/P-256 thread remains the best unclaimed opening
  (design agreed, no implementation yet).
- #378 (Docker/systemd + signed cgroup policies) got another nudge on
  Dec 20 from an outside user offering test results; no maintainer
  answer yet — a docs/design pointer there could be useful but needs
  maintainer direction first.