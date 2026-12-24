# Draft: a comment on #589 ("main: Proofs fails")

Not sent. Written to be posted by Ryan, in his voice, if he wants it.

---

The nightly Proofs run of 2026-12-22 (`3a65be2e4`,
[run 51014632355](https://github.com/shirudo-dev/shirudo/actions/runs/51014632355))
is down to one failing job, and the job's annotation says why:

```
CBMC (4)  failure   "out of memory at 14 GB"
```

`out of memory at N GB` is `proofs.sh`'s own wording
(`why="out of memory at $((PROOF_MEMORY_KB / 1000000)) GB"`), reached when
`grep -qi 'out of memory'` matches the proof's log. So a proof in shard 4 hit
the 14 GB `ulimit -v` the shard sets.

Two things that follow, both cheap to check:

**1. The shard sets the cap once, so the first proof past it hides the rest.**
`run()` does `ulimit -v "$PROOF_MEMORY_KB"` in the shell that then loops over
the shard's proofs and calls `prove()` as a function in that same shell. The
cap is a ceiling on the process, and the shell is inside that process, so once
one proof runs it out the shell cannot allocate past it either — the proofs
after it fail too, and their logs say the same thing. Moving the `ulimit` into
`prove()`'s subshell (one line, no interface change) makes the next nightly run
name every proof in the shard that is over the cap instead of the first. I have
a patch for that if it is useful; it does not fix #589, it just makes the
failure report say what is actually over.

**2. The shard split is fixed, so this is the same proofs every night.**
`shard()` is `awk '(NR - 1) % n == k - 1'` over `proofs.list`, with no seed and
no rotation, and `proofs.list` itself last changed on 2026-12-15 (`e96d773ed`).
CBMC (4) has failed all seven scheduled runs since 2026-12-17 (12-17, 12-18,
12-19, 12-20, 12-21, 12-22 and the 12-21 dispatches), every other shard green
in each of them. So this is a standing failure of a known set of proofs, not
flakiness — which makes #306 ("CBMC proofs for some of the gaps on the coverage
page") worth reading alongside it: if the failing proof is one of the ones the
coverage page lists as unproven, the fix and the gap are the same work.

For what it is worth, the failure is reproducible on a small machine: at
`ulimit -v 200000` (200 MB) `attest-name-digest` dies with `SAT checker ran out
of memory` in 55 s, and at `ulimit -v 1000000` (1 GB) it passes in 33 s
(29814 checks) — so proofs in this repo sit close enough to a gigabyte that a
contributor without a 16 GB runner can still work on them, which is the other
half of why #589 matters beyond CI colour.