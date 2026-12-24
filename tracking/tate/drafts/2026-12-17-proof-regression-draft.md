# DRAFT — question for issue #589 / PR #618 (proof regression and proof-scope docs)

Not sent. Written 2026-12-17 while tracking shirudo-dev/shirudo.

## What the record shows (all from the GitHub API / Actions runs, 2026-12-17)

- The **Proofs** workflow (`.github/workflows/proofs.yml`) has failed on every
  push to main since 2026-12-14:
  - last success: commit `3ce0330b4`, run 49130647847, 2026-12-13;
  - failures: `ef358ff10` (2026-12-14), `2fa781f8b` and `4682ef9db`
    (2026-12-15/16), `9d3fca772` (2026-12-17, run 50009365246).
  - The bot comment on #589 reports all 8 CBMC shards failing at each of
    those commits. The two tip commits (`f7199ede4` "ci: install the libelf
    headers for CBMC" and `1dcf28378` "proofs: model digest decoder results
    in the tree reader", both referencing #589) had **no Proofs run** as of
    2026-12-17 ~11:30 UTC — the Proofs workflow only appears to trigger on
    pushes that change proofs/CI files, and the newest failure predates the
    two fix commits.
- #610 ("ci: fix the CBMC proof failures on main") was **merged** on
  2026-12-17 11:19 UTC — the same push that is now going through CI.
- #589 is still open. Its last bot comment (2026-12-17 09:44) says "still
  failing" at `9d3fca772`, which predates both fix commits.

## Facts about the proof setup (from reading the tree at 1dcf28378)

- `proofs.sh` shards proofs 8 ways (`list <k> <n>`), each shard capped at
  `PROOF_MINUTES`; memory limit `PROOF_MEMORY_KB` (14 GB per #610's body).
- `proofs.sh install-headers` already names libelf-dev (added by
  `f7199ede4`), so the missing-header failure mode should not recur on a
  re-run.
- There is no cbmc-viewer/coverage step in CI; coverage is a documentation
  page (`Documentation/contribute/testing/proof-coverage.rst`), maintained
  by hand.

## Possible ask (pick one, low-key)

1. If the next main push still fails all 8 shards: note that the failure at
   `9d3fca772` predates `f7199ede4`/`1dcf28378`/`#610`, and ask whether a
   re-run on the current tip is warranted before deeper debugging. (The
   next push should answer this on its own — wait for it.)
2. Process question for #618 (proof-scope docs): with 8 shards each capped
   on wall time, and at least two recent regressions that were *infrastructure/
   bound* problems rather than code bugs (missing gelf.h headers; MiniSAT OOM
   at LEN=1 after formula growth), it would be natural to ask whether the
   coverage docs should also state each proof's resource budget (bound,
   memory, expected runtime) so an OOM regression is recognized faster.

## Status

Draft only. Do not file without Ryan. Wait to see the Proofs run on the next
push before writing anything about whether the fixes worked.