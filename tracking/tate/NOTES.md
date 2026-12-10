### Check-in: Wednesday 2026-12-09 (evening)

Second pass of the day; covers e0d0ae1 -> 2cdc678 (19 commits) and everything the GitHub API
shows as of the fetch. The morning entry below stands for the earlier state.

#### New since the morning check-in

- **java-pqc-tls landed and hardened.** PR #544 (the original agent PR) was superseded by #554,
  merged Dec 9 20:26: 16 commits, 32 files, +3,139/-25, 19 commits now on main (e59bd90..2cdc678,
  authored by Borkmann and Fastabend). The tree is `upatches/java-pqc-tls/` (Beefile,
  `type = "java"`, ~800 lines of Java agent under src/ + src24/, a 533-line test/run-tests.sh,
  build.sh). Highlights of what I read in the commits:
  - `64e3687` (Fastabend) refuses peers with no hybrid group by default — strict mode now holds
    *against the application*: a rewritten `NamedGroupInfo.isActive()` inside the agent's copy of
    BouncyCastle keeps only the three hybrid groups no matter what `jdk.tls.namedGroups` or
    `SSLParameters` say (`88bbd50`, with measured OpenSSL 3.5.9 negotiation results on JDK 21/25).
  - `e59bd90` makes BCJSSE build a "Default" SSLContext so a JVM taking its key from
    `javax.net.ssl.keyStore` doesn't silently send no certificate (a real bug the first version had).
  - `05a1bab` rewrites `SSLContext.getInstance` pins on JDK 24+ via the Class-File API instead of
    shipping ASM (src24/ClassFilePinRewriter.java, 89 lines); older JDKs keep the ASM rewriter.
  - The README (read in full) is honest about limits: mitigation inside the app not a boundary;
    only JVMs a systemd user manager starts after load get the agent, system services and
    containers need `-javaagent` in their own unit; an attach doesn't retro-fit contexts made
    before it (strict mode still refuses them); Netty/Conscrypt/JNI-TLS not covered; BCJSSE
    ignores some `java.security` entries and warns per handshake.
  - Supply chain: `libs.sha256` pins 4 jars (bcprov/bcutil/bctls 1.87 + asm 9.11.1), fetch-libs.sh
    verifies SHA-256 from Maven Central and build.sh re-checks.
  - Docs: `Documentation/upatches/write/java-agents.rst` (new in the stack) explains the java
    upatch type; `2cdc678` adds a learn/examples workflow page (+411 lines, includes
    upatches/test/PqcTlsProbe.java and PqcTlsServer.java).
- **#552 (Google Analytics on the docs theme) merged Dec 9 16:46** — commit `e4cd8be`, +10 lines
  in `Documentation/_themes/shirudo/layout.html`, gtag id G-6YTVLWGMKX, no privacy or data-flow
  discussion in the PR or commit message. The concern I flagged in the morning is now a fact on
  main; third-party JS now loads on every docs page of a security runtime project.
- **#548/#549/#551 (utaal's backend async-correctness PRs) closed**, all "Folded into #540 as
  <commit>, redone on its new layout under tools/backend/servers." #540 is still a draft: now
  228 commits, 611 files, +87,610/-2,355, "76 commits behind main". Zero review comments on it.
  #550 (klp RFC) also still zero comments.
- **CI**: issue #553 "main: CI suite fails" (ebb0328, shard 3) opened Dec 9 20:28, auto-closed by
  the bot 8 minutes later — passes again at 10ede20. Latest workflow runs on 6dc5aed all success
  ("Build every commit" cancelled, which I haven't investigated — probably concurrency).
- **#543 (SLH-DSA/LMS beefile signing) still open**, still waiting on the author to reply to
  Borkmann's "atm PQC is only ML-DSA" scoping point. My morning draft
  `drafts/2026-12-08-issue-543-scoping.md` is unchanged and still worth sending.
- **#542 (map_export comment) still open**, my patch at `fixes/542-map-export-comment.patch`
  still unlanded.
- **New open PRs**: #556 (utaal: skills for the Rust tree — `.agents/skills/` gains a
  port-from-main SKILL.md, 153 lines) and #557 (stacked on it: "rusting: carry main through
  2cdc678c3", 19 commits, +3,173). aledbf refreshed his long-open stack (#446-#453, initrd/TPM/
  libbpf) — updated today, still open.
- **Note on the rusting branch**: `git merge-base origin/main origin/rusting` is now 2cdc678 —
  rusting tracks main tip. That makes #557's catch-up nearly automatic next week.
- Issue #543 has no PR; searching "type:pr java-pqc" shows only #554 (merged) and #557.

#### What I verified by running things

- `git fetch` + `git merge --ff-only origin/main` in src/: e0d0ae1 -> 2cdc678 clean (local
  leftovers still in stash@{0}).
- Fetched PR #556 head (tag pr556) and read its `.agents/skills/port-from-main/SKILL.md` in
  full; ran its "find what is not carried" pipeline against the live repo with FETCH_HEAD as
  rusting: merge-base = 2cdc678, 0 main commits since — the pipeline runs, currently empty.
- Read `upatches/java-pqc-tls/README.md` end to end, the Beefile, libs.sha256, fetch-libs.sh,
  and the file list of the security-relevant commits (e59bd90, 88bbd50, 64e3687, 05a1bab).
- GitHub API state: #543 open, #542 open, #552 merged 16:46, #553 closed, #548/549/551 closed
  (folded), #554 merged, #540/#550 zero comments, CI runs on 6dc5aed.

#### Contribution ideas updated

- #556/#557 (Rust porting skills) — NEW, easy-to-medium, best opening right now (see IDEAS.md
  Round 7). The port-from-main skill is good; #557 is a mechanical parity PR whose review would
  benefit from an independent cross-check of the cherry-pick list.
- #543 follow-up draft — unchanged, still ready.
- #542 comment fix — unchanged, still sitting in fixes/.
- #552 — merged; nothing to do beyond possibly a follow-up issue if analytics ever touches
  operator-facing docs pages with sensitive examples. (Not filing anything.)

---

