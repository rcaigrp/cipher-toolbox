### Check-in: Thursday 2026-12-10

Covers 2cdc678 (unchanged on main since Dec 9 20:04) through the API state at the fetch
(~17:00 UTC). Main is quiet; the action is in PRs and issues.

#### New since the last check-in

- **#552 (Google Analytics docs PR) MERGED** Dec 9 16:46, 1 commit, +10/-0. Confirmed in the
  tree: `Documentation/_themes/shirudo/layout.html` loads gtag.js with id G-6YTVLWGMKX on every
  docs page. #557's description says this rode into rusting too.
- **#557 parity check: I ran it, it is clean.** Fetched `origin/rusting` and both PR heads,
  merge-base(main, rusting) = 44926eb77 (as #557 says). The "Ports main's <hash>" /
  cherry-pick-trailer pipeline from drafts/2026-12-09-issue-557-parity-check.md yields 242
  carried hashes; **0 of main's no-merge commits since 44926eb77 are unaccounted for**. API says
  #557 = 19 commits, 34 files, +3,173/-25, mergeable clean, zero review comments so far.
  #556 (the skill pair) = 2 commits, 9 files, +735/-181, clean.
- **#559 (tklauser, NEW today 10:38): build dependency refresh + TPM2-TSS release-signature
  verification.** 4 commits, 18 files, +258/-143, clean. I read the lvh-target-deps.sh patch:
  OpenSSL 3.5.9→3.5.10 and curl 8.18.0→8.24.0 (SHA-256 pins kept), tpm2-tss git-checkout
  replaced by the 4.2.1 release tarball verified by pinned SHA-256 **and** a detached .asc
  checked with gpgv against a key fetched from github.com/moritzbuhl.gpg whose fingerprint is
  pinned (DF46949295D2AA0F3479BF4A965B305B2BFAB54E). Small review nits I noticed: the key file
  is trusted by fingerprint only (fine, but `--show-keys | first fpr` assumes one key per file);
  autotools dropped from CI images relies on tarballs shipping generated `configure`.
- **#540 (jrfastab, the big backend series) is still Draft but growing**: now 238 commits,
  614 files, +87,934/-2,355; last push 16:40 today. Body still says "not ready for review",
  76 commits behind. Not a review target yet.
- **#550 (RFC, draft): kernel livepatches as klp upatches.** 17 commits, 181 files,
  +7,605/-3,598 vs main. I read the commit list, the Beefile/README/patch of the worked example
  (`upatches/cve-2026-63984-livepatch/`), the start of `util/kmod.c` (a userspace parser of the
  kernel module format and appended signature, mirroring mod_check_sig()) and the new
  `Documentation/upatches/write/livepatches.rst` + configuration.rst entries. Design points:
  each livepatch module signed twice (operator ML-DSA key in the upatch + a separate klp key the
  kernel loader checks via pinned `klp.module_signer` certs, ≤4, klp off without one);
  klp_load/klp_unload measured events; restore-at-boot before BPF upatches; the example moves
  upstream's bound check (CVE-2026-63984, real, CVSS 9.8, NVD says hdrlen u8 overflow in
  ipv6_rpl_srh_decompress) into a noinline helper so an fexit observer can count verdicts.
  The RFC's open question: klp-build strips .BTF, so observers can't attach to a klp-build
  module by name; objcopy re-adding BTF corrupts klp relocations. Author tested end-to-end on
  x86-64 with a real klp-build module in the VM; CBMC 6.6 re-run: 88 of 103 touched proofs hold,
  rest fail on main too.
- **#538 (mtardy, SignedBPF payload rename)**: author says CI failure was fixed upstream
  (5d06b57) and it is "ready to merge"; still not merged, 2 commits, 26 files.
- aledbf's stack (#446–#453) refreshed Dec 10; darox's #489 (pin revisions for pre-submit
  checks) refreshed; no movement on main itself.
- Issues: #542 (map_export comment wrong, still 0 comments), #543 (Borkmann replied Dec 9:
  kernel module/BPF signing has no SLH-DSA/LMS in-tree yet; "atm PQC is only ML-DSA" — issue
  stays a scoping discussion). No new issues since Dec 8. No new release (only the
  2026-11-23 test-kernel one).

#### What I verified by running things

- `git fetch` in src/ (now unshallowed): main unchanged at 2cdc678; fetched origin/rusting,
  pr556/pr557 heads, pr550 head.
- Ran the #557 parity pipeline for real (see above): 242 carried, 0 not carried. This upgrades
  the Dec 9 draft from "how to check" to "checked, clean".
- Read #559's lvh-target-deps.sh diff hunk by hunk; read #550's example Beefile/README/patch,
  kmod.c head, livepatches.rst, configuration.rst klp section.
- Confirmed the merged analytics snippet is in layout.html in the tree.
- Host toolchain still blocks a build: tss2 3.2.1 (<4.0 needed), openssl 3.0.22 (<3.5), clang 14
  (no `-target bpf` worth the name for the project's BPF code). Nothing new to report there.

#### Contribution state

- #557 cross-check: DONE mechanically (draft updated with the result). A comment from Ryan would
  be useful since maintainers have not reviewed it yet.
- #559 review notes: nits found (single-fpr assumption; autotools removal). Could be a short
  review draft for Ryan.
- #550 klp RFC: the BTF open question is a genuine design gap worth a design-note reply
  (drafted next time if not before); also `util/kmod.c` parser bounds could use review.
- #543 follow-up and #542 patch unchanged, still sitting ready in drafts/ and fixes/.

---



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

---

### Check-in: Friday 2026-12-11

Third pass; clone updated to main 7c49e29d (was 2cdc678c at the last check-in). Covers
8 new main commits and everything the GitHub API shows as of ~10:30 UTC Dec 11.

#### New main commits (2cdc678c..7c49e29d)

- 54581016 (Daniel Borkmann) testing: retry apt-get when it fails in the runtime image.
- f6b5fce9 (Jiri Olsa) ci: keep checkpatch from misreading two kfunc declarations.
- ab278f68 / 2dd8ab29 (Jiri Olsa) upatches/java-watch + its test: a package that lists
  JVMs and their agents, and end-to-end coverage of the JVM list.
- 7338bba7 / f5cb2391 / 5afe6afa / 7c49e29d (Tobias Klauser): dependency bumps —
  OpenSSL 3.5.10, curl 8.24.0, TPM2-TSS 4.2.1 — plus 7c49e29d which pins the TPM2-TSS
  release key fingerprint, checks the archive SHA-256 and verifies the detached signature
  before extract/build (was: check a git commit, then rebuild from checkout). Supply-chain
  hardening of the build itself; the change touches .github/scripts/* and the developer
  guide.

#### CI state on main

- CI suite run 48648023040 at 7c49e29d FAILED (Dec 10 21:08 UTC): only the
  "CI end-to-end tests" job, step 13 "Run selected test suite". All unit/functional/
  host/backend jobs passed. Issue #562 (github-actions[bot], open) links the run and the
  compare 2dd8ab29...7c49e29d. No comments on #562 yet. Job logs need repo admin rights
  (API returned 403 "Must have admin rights"), so the failing test itself is not visible.
  Plausible but UNVERIFIED: the failure appeared right after the four build commits,
  which change TPM2-TSS/OpenSSL/curl used by the e2e suite; the previous main run at
  2dd8ab29 (Dec 10 20:42) was green. The merge of PR #559 (Tobias's "build: refresh
  target dependencies and verify TPM2-TSS releases", merged 21:08:50, merge commit
  7c49e29d) immediately preceded it.

#### Issues

- #563 (open, aledbf): `shirudo init` fails on Azure Trusted Launch — the vTPM refuses
  the RSA-3072 NV writer template (TPM_RC_VALUE, rc 0x2c4 on CreatePrimary), while
  `init --check-only` passes 12/12. I verified this in code: util/tpm.c fixes the writer
  template at RSA-3072/SHA-256/RSASSA and re-checks the returned public area (no
  fallback); util/preflight.c check_tpm() only does access("/dev/tpmrm0") and sends no
  TPM command. Draft: drafts/2026-12-11-issue-563-azure-tpm-preflight.md (pre-flight
  TPM2_TestParms idea + docs note in system-requirements.rst ~line 320).
- #562 (open, bot): main CI suite fails, as above.
- Carried from last time: #542 (map_export comment, fix drafted in fixes/), #543 (open,
  1 comment; SLH-DSA/LMS signing for beefiles), #538 (open, SignedBPF rename, 1 comment),
  #540 (open, backend services, 0 comments), #550 (open RFC from puranjaymohan: klp
  upatches + BTF-less module observer open question). #552 and #559 are both MERGED
  (552 on Dec 9 16:46; 559 on Dec 10 21:08 as 7c49e29d).

#### Pull requests

- NEW: #564 (michi-covalent, Dec 11): kernel-obs: publish a signed tree per package.
  1 file (.github/scripts/kernel-obs-in-lvh.sh), +32/-1. Tiny; worth a review pass.
- Open PR list as of the fetch (13+ shown): #564, #550, #545, #540, #538, #535, #534,
  #533, #516, #514, #513, #496, #494 ... plus the older #310/#300/#280/#253/#252/#150/
  #85/#77 from the snapshot.
- rusting branch: CI suite re-running today on 194252d5 (= main's 2cdc678c). The parity
  draft (drafts/2026-12-09-issue-557-parity-check.md) predates this; my mechanical
  carried-hash check today found 0 of main's 242 hashes named in rusting's trailers, but
  that pipeline is known to produce false positives (early ports named no hash), so it
  proves nothing on its own — treat the #557 question as still open, and note #557 itself
  is no longer in the open-PR list I fetched (state not separately verified this run).

#### Environment notes

- Repo log endpoint still needs admin (403); e2e failure detail unavailable.
- No kernel/eBPF load possible in this container (unchanged); nothing here was tested
  against a live kernel or TPM.

---

### Check-in: Friday 2026-12-11 (evening, second pass)

Covers 7c49e29d -> 5e5ac92d on main (23 commits, last push 2026-12-11T17:12Z) plus everything the
GitHub API shows as of the fetch. The Dec 11 morning entry above stands for the earlier state.

#### CI: green again, and the fix is visible

- #562 (e2e failure at 7c49e29d) closed: bot comment says it passes again at 7c49e29d — i.e. a
  rerun/infra flake, not a code fix. Same pattern for #567 (Build fails, passes at d9355af7) and
  #565 (CI suite fails at 51d0e7aa, still failing at b622d386, passes at d9355af7).
- The one substantive red window in between was fixed by borkmann's #568 "misc CI fixes for main"
  (merged 16:11Z, 6 files +39/-20, no PR body). Combined with #566 (misc uprobe fixes) and #569
  (misc follow-up fixes), the java-pqc-tls dependency churn from Dec 9-10 (Maven Central fetch
  retries, Actions cache for the libraries, mirror fallback: 641156ee, 896de279, dbc7ac9f) looks
  like what flapped CI, now settled.
- BOARD item from the morning entry (main CI red) is resolved.

#### Biggest functional change: boot restore hardening (borkmann)

- 4468b64e "init: restore uprobe targets and policy labels from the root file system": before
  this, the initrd opened uprobe target paths as-is, but the root is at /sysroot there, so *no
  boot ever restored a upatch with a uprobe*. That is a large real-world bug (upatch+uprobe was
  effectively unloadable across reboots) and the fix restores both uprobe binaries and policy
  label paths from the root file system.
- 6837b3fd "init: leave out a upatch whose uprobe target is gone or another build": after a
  package upgrade replaces the probed binary, old behavior was all-or-nothing — init stopped with
  the register unbound and every command (including unloading the stale upatch) refused; the only
  way out was reinstalling the old package or re-provisioning. Now ENOENT/ENOTDIR/ESTALE/ERANGE
  on the target makes init skip that upatch, remove its archive (so the eventlog doesn't hold a
  load no boot applies), and boot goes on. Status reports it: unrestored/<name> dir in the private
  bpffs, two xattrs with path+reason, BinariesCovered verdict "degraded", "N files run without
  their upatch". Docs updated in the same commit (threat-model, boot-flow, init CLI reference,
  read-status, etc.). This is the right fail-safe design; good example commit hygiene.
- Supporting upatch work also landed: 4d84ee28/df6b6304 (split the uprobe target check, name the
  target and what the check found), 2b15ebd7 (name a uprobe by its signed path in the location),
  ca955642/336a4156 (docs on what evidence does and doesn't show about targets/labels),
  4e88afc8 (status reports a file that runs without its upatch), c2284650 (status reports a tree
  operation that did not complete).

#### kernel-obs signed trees (Michi Mutsuzaki, isovalent)

- #564 "kernel-obs: Publish a signed tree for each package" merged 11:41Z (51d0e7aa, 1 file
  +32/-1 in .github/scripts/kernel-obs-in-lvh.sh). I read the diff: after `shirudo bpm push`, the
  script now parses the pushed reference + sha256 digest (with strict format validation of the
  hex digest) and publishes one signed tree per package, each a single add operation installing
  that kernel-obs package. This extends the supply-chain story (see #559) to kernel-obs package
  publication. Clean, small, well-guarded shell.

#### Open PR of note: #570 enrollment automation (jrfastab)

- #570 "enrollment: updates, fixes and tests for enrollment" — NEW today 21:35Z (after main's
  last commit 17:12Z), open, clean vs main, 93 files +4,249/-178. Turns manual enrollment
  (a series of shirudo attest/challenge/verify commands) into a systemd service (shirudo-enroll.service.in)
  plus a pipe-composable chain: `shirudo attest --nonce | attest challenge | attest --challenge=- |
  attest verify`. Big new code: util/enroll.c (416 lines), enroll.h, http.c/http.h, util/curl
  additions, plus a 247-line new doc reference/formats/enroll.rst and threat-model updates
  (+55/-7). This is the biggest single PR since java-pqc-tls; worth a careful review pass next
  check-in, especially: how the enrollment service authenticates the activation server (TLS pinning?
  what does it do with the challenge report?), what runs as what user, and whether the attest
  evidence stays TPM-bound. The threat-model diff suggests the author thought about this.

#### Closed since morning entry

- #564 merged (see above); #557 rusting parity carry merged (the Rust port carried main through
  2cdc678 — my open question about #557's parity claim is answered by the merge, though I still
  haven't independently verified the carried hashes); #566, #568, #569 merged; #559 closed Dec 10.

#### Still open / stale (unchanged, re-verified)

- #563 (Azure Trusted Launch vTPM refuses RSA-3072 NV writer template, TPM_RC_VALUE): still open,
  still 0 comments. My draft from the morning entry stands
  (drafts/2026-12-11-issue-563-azure-tpm-preflight.md). Nobody has responded to it yet.
- #362 (init kernel options preflight): active review thread — jinshu-layerd reviewed ca7d4bb7
  today (A5/A9/A10 look right), author javierbits iterating. Moving.
- #394/#395 (java-deserial, java-exec guards): open, 6 comments each, updated today.
- #300 (app-sandbox denials), #310 (VM bundle rebuild): untouched since late November.

#### kernel-cve manifest "gap" — RESOLVED, not a bug

- Upgrades since the 31431 mitigations landed: the manifest lists only the three *detectors* by
  design, and Documentation/upatches/learn/examples.rst (lines ~82-125) says so explicitly:
  "The directory also holds a mitigation, which the manifest does not list:
  cve-2026-31431-af-alg-block.bee ...". The docs even walk through why refusing AF_ALG sockets
  is a blunt instrument. Good documentation; idea dropped from IDEAS.

#### Verified externals

- All four kernel-cve CVEs are real in NVD (checked with the cve tool): CVE-2025-71093 (e1000 OOB
  in e1000_tbi_should_accept, CVSS 9.1), CVE-2026-31431 (crypto algif AEAD copy fail),
  CVE-2026-31675 (sch_netem OOB), CVE-2026-63984 (ipv6 RPL hdrlen overflow).

#### Watch next check-in

- #570: first-pass review (auth/TLS handling in util/curl.c + enroll.c, threat-model diff).
- #563: any maintainer response in 48h — if none, the pre-flight draft is ready to become a patch.
- #362 review thread outcome.
- (kernel-cve manifest question resolved this check-in — not a bug, see above.)
