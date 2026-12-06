# Triage: three red main-CI issues (#512, #519, #520)

All three are auto-opened by the CI stale-bot on main, all around the same
commit window (4959f49...f852db1). Likely one root cause, but they are
*different* failing jobs:

- #519 main: CI suite fails — failed: **CI functional tests (shard 2)**. Last green before changes e4cb3cb...f852db1.
- #512 main: Sanitizers fails — failed: **TSan (clang), ASan+UBSan (clang)** at e4cb3cb, still red at f852db1; comment by @borkmann says "looking into it".
- #520 main: Proofs fails — no detail visible yet.

First step: read the three Actions runs (links in each issue) and diff the failing test/proof names across the three runs; if the same source files changed in 4959f49..f852db1 are common to both, it is one bad commit (e.g. tls-pqc-kex wiring or the end2end tls-pqc-kex change in fea8a99 / f852db1) and one fix should clear all three.

Not a Ryan-authored fix; this is a triage note.
