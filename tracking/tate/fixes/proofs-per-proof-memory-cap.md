# proofs.sh: cap each proof's memory on its own, not the shard's

**File:** `proofs-per-proof-memory-cap.patch`
**Answers:** issue #589 ("main: Proofs fails") — the nightly Proofs lane, and
specifically the CBMC (4) shard's failure inside it.
**Change:** `.github/scripts/proofs.sh`, 1 file, +21/−2, one behaviour change.

## What it changes

`.github/scripts/proofs.sh` sets `ulimit -v $PROOF_MEMORY_KB` (14 GB) once in
`run()`, in the shell that then loops over the shard's proofs, and calls
`prove()` as a function in that same shell. A hard `ulimit` is a ceiling on the
process, not on the proof: once it is set, the shell cannot allocate past it
either, and it cannot raise the ceiling back for the next proof. So a proof that
grows past 14 GB fails — and so does every proof after it in the same shard,
because the shell that runs them is already inside a process that has hit the
cap.

The patch moves the cap into `prove()`'s subshell:

```sh
	(
		ulimit -v "$PROOF_MEMORY_KB"
		TMPDIR=$work/$name timeout "$((PROOF_MINUTES * 60))" \
			"$proofs/run.sh" -v "$name" </dev/null >"$log" 2>&1
	) || status=$?
```

Each proof gets a fresh process with a fresh ceiling, so the proof that runs
past it is the one that reports it, and the rest of the shard still runs. The
`# shellcheck disable=SC3045` comment that used to sit above the shard-level
`ulimit` moves with it (dash and bash both take `-v`; shellcheck's default
severity still reports SC3045, and the project's Lint job runs
`ludeeus/action-shellcheck` at `severity: error`, so leaving the directive out
would be fine for CI — keeping it keeps `shellcheck` clean at default severity,
which is what the script had before).

## Why it matters now

Nightly run [51014632355](https://github.com/shirudo-dev/shirudo/actions/runs/51014632355)
on `3a65be2e4` (started 2026-12-22T08:48Z, `schedule`):

| job | conclusion |
| --- | --- |
| Lean4 | success |
| CBMC (1) (2) (3) (5) (6) (7) (8) | success |
| CBMC (4) | **failure** |

The CBMC (4) job's only annotation is `out of memory at 14 GB`, and step 5
("Run the CBMC proofs of shard 4") is the failing step. That string is produced
by `proofs.sh` itself (`why="out of memory at $((PROOF_MEMORY_KB / 1000000)) GB"`)
after `grep -qi 'out of memory'` matched the proof's log — i.e. a proof in
shard 4 hit the cap. CBMC (4) has failed every scheduled Proofs run since
2026-12-17 (7 runs: 12-17, 12-18, 12-19, 12-20, 12-21, 12-22, plus two
`workflow_dispatch` runs on 12-21), which is issue #589.

The shard split is fixed (`awk '(NR - 1) % n == k - 1'` over `proofs.list`), so
this is not noise from a rotating set: the same proofs land in the same shard
every night. What the patch cannot tell a maintainer is *which* proof in shard
4 ran out of memory and whether the ones behind it also failed — the failure
report stops at the first one it cannot attribute. That is the point of the
change: after it, one nightly run names every proof in the shard that cannot
fit, instead of one.

It is also the smaller half of what I had sketched in `code/per-proof-memory-cap.patch`
(Dec 18): that one also gave each proof its own `timeout` subshell and made the
limit overridable from the environment. This one is the minimal version — one
subshell, one comment block, no interface change.

## How I tested it

On this host (Debian 13 container, 24 CPUs, CBMC 5.95.1 installed by the
project's own `.github/scripts/proofs.sh install-cbmc`, headers by
`install-headers`):

1. **Syntax and lint** — `bash -n` and `sh -n` both exit 0;
   `shellcheck -s sh .github/scripts/proofs.sh` exits 0 at default severity and
   with `-S error` (the project's Lint setting).
2. **The shard split is unchanged** — `sh .github/scripts/proofs.sh list k 8`
   gives 24, 24, 24, 24, 23, 23, 23, 23 proofs before and after the patch, run
   with both `sh` and the script's own executable bit. `list` with a bad
   argument still dies with usage and exit 1.
3. **A proof under a small cap still proves** — with `ulimit -v 1000000` (1 GB)
   in the subshell, `testing/proofs/cbmc/run.sh -v attest-name-digest` prints
   `ok attest-name-digest 29814 checks, 33s` / `proofs: 1 hold` and exits 0,
   five runs in a row (32–34 s each):
   `code/proof-1gb-ok-attest-name-digest.log`.
4. **A proof over a small cap reports out of memory and does not stop the run**
   — with `ulimit -v 200000` (200 MB) the same proof exits 1 with
   `SAT checker ran out of memory` / `Out of memory` / `proofs: 1 of 1 failed`
   in its log (`code/proof-200mb-oom-attest-name-digest.log`) — exactly the
   string `prove()` greps for, so the `why="out of memory at N GB"` path is the
   one that fires. The surrounding loop was not disturbed by it: the proof
   before and after still ran (5 × ok in step 3, each in its own subshell).
5. **The saved patch applies to current main** — `git apply --check` of
   `proofs-per-proof-memory-cap.patch` against a worktree at `3a65be2e4`
   exits 0, and after applying it `bash -n`, `sh -n` and `shellcheck -s sh`
   all pass on the result.
6. **Not run end to end**: `proofs.sh run` needs the full shard (24 proofs,
   ~15 min each on a fast host) and CBMC of the version CI pins; I ran the
   proof invocations the script makes, not the whole `run` path, and I did not
   reproduce a 14 GB failure (this host has 61 GB total, 19 GB available).

## What this is not

Not a fix for #589. If a proof in shard 4 genuinely needs more than 14 GB, the
right answer is to reshape that proof (the script's own comment says a proof
past either cap "is one to reshape"), and PR #670 ("proofs: fit the two-segment
tree sync walk within the CI cap") is the project's attempt at one of them.
This patch only makes the nightly run *say* which proofs are over the cap
instead of failing the first and shadowing the rest.

**Status: draft, untested against a real CI run, never sent.**