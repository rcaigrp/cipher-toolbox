# Shirudo Contribution Ideas

## Core Utility Tests

### Status: Drafted (patch for Ryan to send)
- **Issue**: `upatch_table.c` and `similar.c` lack unit tests (#255).
- **Description**: Added `testing/unit/similar.c` (8 cases) and `testing/unit/upatch_table.c` (3 cases). Patch at `tracking/tate/fixes/unit-tests-similar-upatch-table.patch`; 11/11 cases pass via direct gcc run. Full `make -C testing unit/...` blocked: host lacks tss2 >= 4.0, OpenSSL 3.5+ and clang `-target bpf` (config aborts).
- **Difficulty**: Medium
- **First step**: Land when host toolchain is available; otherwise send to Ryan for manual run.

## Documentation Review

### Status: Not Started
- **Issue**: #422 (docs: quick guides → local registry/publish package) and #150 (index page copy).
- **Difficulty**: Easy
- **First step**: Review docs for gaps in `docs/` and #150/#422.

## Kernel Robustness

### Status: Not Started
- **Issue**: #38 (sb_umount walk breaks systemd units, 💬6), #290 (make -C testing vm unprivileged Debian 13).
- **Difficulty**: Hard (kernel/validator context)
- **First step**: Read issues, sketch fix path.

## SBOM / Operator Fixes

### Status: Not Started
- **Issue**: #238, #239, #240 (SBOM drill-down scoping, unreadable local store, write-once image race).
- **Difficulty**: Medium
- **First step**: Review each issue for actionable scope.

## Round 2 additions (2026-11-30)
- #415 init pre-flight vs confidentiality lockdown (bug, 💬2) — investigate init pre-flight vs confidentiality; first step read issue + init code path.
- #353 kernel-obs IPv4-from-IPv6 socket miss (bug, 💬1) — bpf-side matching logic; needs runtime context.
- #302/#303 java upatches (enhancement, 💬2 each) — new shields; needs java runtime test context.
- #335 init pre-flight A5/A9/A10 (💬1) — small; likely a checklist extension.
- Note: #422 (local registry note) appears addressed by c3fd900/01707d6-era docs commits — re-check #422 status.

## Round 3 additions (2026-12-01)
- #415: pre-flight confidentiality bug — DO NOT duplicate; PR #420 is open (ilai-nox, 187+/22-, 46 checks). Watch for merge; verify #415 closes.
- #335 (pre-flight A5/A9/A10 kernel prereqs, 💬1): not started. Easy-medium; read util/kernel_prereq.c + builtin-init.c pre-flight path.
- #302/#303 (java-deserial, java-exec shields, 💬2 each): not started; upatches area.

## Round 4 additions (2026-12-01)
- #400 (upatch load: report E2BIG on a full trampoline hook explicitly) — small, well-scoped: add -E2BIG branch in builtin-upatch.c cat_from_attach_err(), message naming failing hook, plus unit test and docs. Status: not started. First step: read builtin-upatch.c.
- #338 (kernel-cve detectors don't load on test VM) — CI/functional-tests gap; not a quick fix. Needs VM test setup; likely a build-config issue. First step: read issue #338 and testing/ functional-tests. Do NOT attempt kprobe-dependent shields on this container.
- #150 docs index page copy (open PR by jgcolvin-iso) — in flight; not duplicate.
- Existing: unit-tests patch (11/11 direct-gcc) still awaiting Ryan/toolchain verify.

## Round 3 additions (2026-12-02)
- #484 keys: hidden global der_store[128] cache fails keys_load -E2BIG after 128 distinct certificates (this file shows der_store[8*KEYS_MAX] — worth confirming whether the cap or the E2BIG path changed) — verify, suggest clearing/bounding the cache.
- #338 kernel-cve detectors can't load on test VM — design note candidate; not code-fixable here (needs VM/kernel).
- #472 static libcurl hardcodes Debian /etc/ssl/certs/ca-certificates.crt (absent RHEL 9) — small docs/config fix candidate.

## Round 5 additions (2026-12-02)
- #472 (static libcurl hardcodes Debian CA bundle path; absent RHEL 9) — PATCHED and saved: tracking/tate/fixes/ca-bundle-path.patch (+ .md). Verified via make -pn and sh -n; full curl build not run. Status: awaiting Ryan to send.
- #484 (der_store cap) — NOT verified; current source shows 8*KEYS_MAX, not the "128" in the issue. Don't act until confirmed.
- #338 (kernel-cve detectors can't load on test VM) — design-note candidate; needs VM/kernel, not fixable here.

## Round 3 additions (2026-12-03)
- **#400** (E2BIG at link_create reports "unknown") — DONE as a minimal patch at `tracking/tate/fixes/e2big-hook-full.patch` (+ .md): `case -E2BIG: return "hook_full"` in cat_from_attach_err. Not compiled/tested on this host (no kernel/eBPF). Needs docs + unit test to fully satisfy #400.
- **#484** (der_store exhaustion at 128 distinct certs) — not fixed; issue read, code confirmed (`der_store[8*KEYS_MAX]`, monotonic `der_stored`, no reset API). Fix needs a release/reset API or per-set tracking — design decision for maintainers; cheap to sketch.

## Round 3 additions (2026-12-04)
- #484 (der_store exhaustion) — code confirmed again: static `der_store[8*KEYS_MAX]`, monotonic `der_stored`, no release/reset API. Medium. First step: design note in drafts/ (ownership model) before code.
- tpm_pcr_read_mask (recent) — worth reviewing the -ENOENT naming behavior and the CBMC proofs; possible test gap: multi-bank PCR reads. Low effort.

## 2026-12-05 (Saturday)
- #478 (config line-limit/eventlog/label alignment): confirmed still open and reproducible in code. First step: draft patch aligning host reader (4223) and image validator (1023) limits, validate eventlog.max_bytes ≤ JSON_MAX_BYTES, trim/validate label keys; add tests. Not yet drafted.
- #512 sanitizer failure: cause unknown; Borkmann "looking into it"; later comment says still failing at f852db1. No local reproduction. Recheck later.
- tls-pqc-kex (new upatch Dec 3-4): review as a potential contribution target — check the package's doc for test coverage gaps; not yet read deeply.

## Round 4 additions (2026-12-05)
- tls-pqc-kex review: hard-codes one libssl build's offsets; check the end2end t9115 path actually exercises the "Build and publish" flow and that the Beefile fixture pins the constants. Medium/easy read.
- #512/#519/#520 CI red: three new auto-opened CI issues (Proofs, Sanitizers, CI suite). Read the latest comments; likely blocked by the same root cause. Low effort triage.
- #378 (Docker/systemd compat question, 💬1): operator-facing; help draft a clarifying answer or doc note. Easy.

## Round 4 additions (2026-12-06)
- #519/#512/#520: three red main-CI issues, same commit window (4959f49...f852db1) — triage note drafted in drafts/2026-12-06-main-ci-triage.md. First step: read the three Actions runs and diff failing test/proof names; likely one root cause (possibly the tls-pqc-kex wiring in fea8a99 / f852db1). Easy-medium.
- #478: config validation mismatch (host reader 4,223-byte lines vs image validator 1,023; eventlog UINT64_MAX vs 8 MiB JSON_MAX_BYTES; silent label truncation). Still the clearest code-level defect; patch not started. Medium.
- #378 (Docker/systemd compat, question): read and draft an operator answer. Easy.

## Round 3 additions (2026-12-06)
- #526 (signed attach metadata null hook) — Easy/Medium, analysis only. First step: maintainer sign-off on format, then patch + test fixture build. Draft in drafts/2026-12-06-issue-526-attach-metadata-hook.md.
- #522 (proof OOM) — Medium, analysis only. First step: diff f517e02 proofs, try smaller LEN/unwind. Draft in drafts/2026-12-06-issue-522-proof-oom.md.
- #527 (t6125 json-glib) — Easy, analysis only. First step: inspect t6125 fixture bundle/deps. Draft in drafts/2026-12-06-issue-527-t6125-swtpm.md.
- #353 (IPv4/IPv6 match) — Medium, unread. First step: read the issue and the match code.
- #528 (check-spdx realpath) — Easy. First step: read the check-spdx docs/script.

## 2026-12-07 additions
- #532 (docs: hold nginx to PQ TLS — include BUILD ID / libssl.so.3 mismatch error) — Easy/Medium. First step: draft the error message + doc note for Documentation/start/guides/post-quantum-tls.rst (added in f852db1). The draft is a doc-only patch; never send.
- #520 (main Proofs failing) — Medium triage. First step: read the CI run named in the issue, compare proof logs against #522's memory report; possibly the same root cause as upstream tls-pqc-kex changes.
- #528 (check-spdx realpath dependency) — Easy. First step: read the check-spdx script/docs for the GNU realpath usage.

## Round 3 (2026-12-08)

- **#542 (config comment, Easy)** — Fixed on branch fix/542-map-export-comment; patch at fixes/542-map-export-comment.patch. gcc syntax check passed; full build unverified.
- **#543 (beefiles with SLH-DSA/LMS-HSS, Medium/Hard)** — enhancement; review beefile sign/verify code paths before scoping. Not started.
- **#520 / #522 (proofs, Medium)** — still untriaged; first step is reading #520 comment thread.

## Round 5 additions (2026-12-08)
- #543 (beefile SLH-DSA/LMS-HSS) — Medium-hard, scoped. Draft: drafts/2026-12-08-issue-543-scoping.md.
  First step: comment proposing SLH-DSA-first (OpenSSL 3.5+ has it; LMS needs state tracking + external provider).
- #520 (main: Proofs fails, CBMC (1)/(3)) — still open after #536/#537 merged (both addressed the t3004/6 GB proof
  failures, not these CBMC jobs). Medium. First step: read the Dec 8 run 48066938880 job logs for CBMC (1) and (3).
- #540 (backend: tree/upatch/SBOM services, draft PR, 76 commits behind main) — big surface; review-readiness comment
  or a review pass once rebased. Info/medium.
- #544 (java-pqc-tls Java agent) and #533 (replace function/lib from signed upatch) — new security-sensitive attack
  surface (runtime library replacement into processes); worth reading for the feedback section.

## Round 6 (2026-12-09)
- **#520 CLOSED** — proofs CI green on main since PR #546 (14 GB cap) + 250e955 (tpm-kdf split). Done, no action.
- **#543** — Borkmann replied Dec 9: kernel module/BPF signing has no SLH-DSA/LMS in-tree, "atm PQC is only ML-DSA".
  Still open. Our drafts/2026-12-08-issue-543-scoping.md proposed SLH-DSA-first; a follow-up should note that
  beefile verify is userspace (OpenSSL 3.5+ SLH-DSA applies now) even though kernel signing can't use it yet.
  Medium-hard; only worth a draft if Ryan wants to send it.
- **#542** — still open/unlanded; fixes/542-map-export-comment.patch remains available.
- **#552** (docs: google analytics, +10/-0 layout.html) — worth a short note if asked: third-party tracker in
  docs served from a security project's site. Not drafted.
- **#550** (klp upatches RFC, draft, huge) — interesting design read for the feedback section; observer half
  doesn't work with BTF-less klp modules yet. The "CVE-2026-63984" id in its example is UNVERIFIED (not checked vs NVD).
- **#548/#549/#551** (utaal backend stack, draft-based) — good async-correctness work; review-read once #540 is rebased.
- #478 (config validation mismatch) — still the clearest open code-level defect if Ryan wants a real patch.

## Round 7 additions (2026-12-09 evening)
- **#556 + #557** (utaal: skills for the Rust tree; rusting parity catch-up) — NEW, best opening.
  #556 adds `.agents/skills/port-from-main/SKILL.md`; I read it and ran its "find what is not
  carried" pipeline live (merge-base is now 2cdc678, so the pending list is empty today — it
  refills as main lands). #557 is the stacked parity PR (19 commits, +3,173). Contribution:
  independently verify #557's carried-commit list against the skill's pipeline and report any
  main commit rusting still lacks — easy, mostly script-running. First step: fetch both PR heads
  and run the pipeline for the week's window.
- **#543** (SLH-DSA/LMS beefile signing) — still open, no replies since Borkmann's scoping point.
  Draft ready at `drafts/2026-12-08-issue-543-scoping.md` (userspace OpenSSL can do SLH-DSA now;
  kernel signing is the blocked half).
- **#542** (map_export comment) — still open; patch at `fixes/542-map-export-comment.patch`
  unlanded, 15 minutes to rebase and send.
- **#540** backend stack — draft, 228 commits / 611 files / +87.6k, zero reviewer comments. Not a
  contribution opening yet; watching whether the size gets challenged or split.
- java-pqc-tls follow-on gaps (from reading the merged README): docs could gain an operator note
  on `-javaagent` for system services/containers and on JDK's planned dynamic-agent-loading
  restriction; not filed anywhere yet — low priority until someone asks.

## Round 8 (2026-12-10)

- **#557 parity cross-check — DONE.** Ran the port-from-main pipeline for real: base 44926eb77,
  242 carried hashes, 0 uncarried commits on main. Draft updated
  (`drafts/2026-12-09-issue-557-parity-check.md`) with the result. Remaining: Ryan could post it
  as a review comment; optional next step is a semantic spot-check of the java-pqc-tls package
  under rusting's build.
- **#559 (tklauser, build deps + TPM2-TSS release-signature verification) — review draft, EASY.**
  Read the whole lvh-target-deps.sh diff. Nits: (a) gpg fingerprint check takes the *first* fpr
  of github.com/moritzbuhl.gpg and fails only on mismatch — fine, but worth a word; (b) relying
  on tarballs shipping generated `configure` (autotools dropped from CI images) is reasonable but
  should be stated; (c) OpenSSL/curl stay pinned by SHA-256 only, while TSS gains signature
  verification — an asymmetry worth a sentence. Status: not drafted yet; small enough to do fast.
- **#550 (RFC: klp upatches, kernel livepatches) — DESIGN NOTE, MEDIUM.** Read the example
  package (CVE-2026-63984 — real, CVSS 9.8 per NVD), util/kmod.c, klp docs. Genuine open
  question in the PR itself: klp-build strips .BTF so BPF observers cannot attach by function
  name, and re-adding BTF corrupts klp relocations. A design note with concrete options
  (ship a .BTF sidecar keyed by build-id; attach to the pre-livepatch symbol; ask klp-build for
  BTF preservation) would be a good contribution. Status: not drafted.
- **#542 (map_export comment) — patch ready** at fixes/542-map-export-comment.patch; issue still
  open with 0 comments, so the author has had no response — Ryan may want to nudge or land it.
- **#543 (SLH-DSA/LMS) — unchanged**: Borkmann's Dec 9 reply stands (no in-tree kernel signing
  alternatives yet); our scoping draft (drafts/2026-12-08-issue-543-scoping.md) still fits as a
  follow-up on the userspace-only half.
- **#540 backend series**: draft, 238 commits/+88k lines, 76 behind — not a review target yet;
  re-check size trend in two weeks.

## 2026-12-11 additions
- #562 (main: CI suite fails at 7c49e29d, e2e job only) — Medium triage. Failure detail
  needs repo admin (403 on logs), so first step: watch #562 for a bot comment with the
  failing test name, then correlate with the 4 build commits (TPM2-TSS/OpenSSL/curl).
  Possible link to the #559 dependency refresh; not verified.
- #563 (Azure Trusted Launch vTPM vs RSA-3072 NV writer) — Medium; code-verified gap in
  util/preflight.c check_tpm() (device-exists check only, no TPM command) vs the fixed
  RSA-3072 template in util/tpm.c. Draft: drafts/2026-12-11-issue-563-azure-tpm-preflight.md.
  First step: sketch the Esys_TestParms pre-flight against util/tpm.c's ESYS setup.
- #564 (kernel-obs: signed tree per package) — Easy review. 1 file, +32/-1 in
  .github/scripts/kernel-obs-in-lvh.sh. First step: read the diff, check the signing path
  matches the existing signed-tree conventions.
- rusting/#557 parity — still open; today's mechanical check found 0/242 hashes named in
  rusting trailers but the pipeline is false-positive-prone, so no conclusion. Recheck
  when the rusting CI suite run (194252d5) finishes.

## Added 2026-12-11 (evening check-in)

- [x] **kernel-cve manifest completeness — CLOSED, not a bug (2026-12-11).** Verified:
  manifest.json intentionally lists only the three detectors; the 31431 mitigation is documented
  as deliberately unlisted in Documentation/upatches/learn/examples.rst. Dropped.
- [ ] **Review #570 (enrollment automation, jrfastab).** Big open PR (93 files, +4.2k) merging
  manual `shirudo attest` steps into a systemd service. A careful security review as an outside
  contributor is valuable: TLS/auth of the activation server, privilege of the enroll service,
  TPM binding of the evidence. Difficulty: medium-hard. First step: read util/curl.c diff and
  the threat-model delta.
- [x] **#563 Azure vTPM pre-flight (carried over).** Draft written
  (drafts/2026-12-11-issue-563-azure-tpm-preflight.md); still no maintainer response. Would
  become a patch once #563 gets a reply or Ryan decides to propose it directly.
- [ ] **#362 (init kernel options) review support.** Active thread (reviewed Dec 11). An
  independent check of ca7d4bb7 could help move it to merge. Easy-medium.

## 2026-12-12 update

- **#572/#573 (OpenSSL 4.1 build):** sayboras fixed the build break (#572) the same
  day and opened #573 (2 files, +27/-8, mergeable clean). Draft CI-angle comment at
  drafts/2026-12-12-issue-573-ci-openssl4.md. Status: drafted, not posted.
- **#570 (enrollment) MERGED Dec 12 01:53Z** as 1b0ab2ea, fast-forward, 18 commits,
  93 files, +4251/-178. Main now carries the whole enroll feature (P-384 EK identity,
  enroll-mock functional tests, unconfirmed status state). #571 (tenant ids via token,
  16 commits, 178 files, +2742/-1144) is built directly on it — review it as a unit
  with the merged enroll code now in-tree.
- **#428 (java attach) active:** refreshed Dec 12 12:12Z; 19 commits, 70 files,
  +4564/-300, mergeable clean. New: t3123 attach test, java-attach fuzz corpus,
  threat-model.rst paragraph on the attach listener (R24), new java-upatches.rst.
  Status: watch for review; not ours to do.

## 2026-12-12 update (late)

- **#573 MERGED 2026-12-13T00:17:41Z** (verified via API); #572 closed completed.
  Main is 3ce0330b. The CI-coverage angle in drafts/2026-12-12-issue-573-ci-openssl4.md
  is now stale (fix merged) but still true: CI pins OpenSSL 3.5.10 everywhere
  (vm-toolchain.sh, msan-deps.sh, sanitizer-openssl-deps.sh, lvh-target-deps.sh,
  coverity.yml), so the new 4.x `#if` branches never compile in CI. Could redraft
  as a gentle "opt-in 4.x CI job / nightly" note. Difficulty: easy. Status: draft stale.
- **Minor review nit (not filed):** util/crypto_openssl.c:386 uses
  `OPENSSL_VERSION_PREREQ(4,1)`, a macro defined by OpenSSL headers (verified in
  /usr/include/openssl/opensslv.h on a 3.0 host), not in-tree; the tree's own
  idiom is OPENSSL_VERSION_NUMBER comparisons (util/sign.c). If OpenSSL ever drops
  the macro, `#if` silently takes the old-API branch. Low severity.
- **#577 (SPDX quoted-header fix, open PR):** Easy to review. I ran
  testing/ci-checks/t0002-check-spdx.sh on main: 10/10 ok — existing tests miss
  the bug; PR adds the regression test. Good candidate if Ryan wants a small review.
- **#574/#575/#578 (Azure vTPM / SR-IOV, ThatBenFella):** #574 overlaps my
  #563 draft (same RSA-3072 NV writer template family). #575 (SR-IOV VFs classed
  virtual so xdp/1 upatches wait silently, XdpCovered stays OK) is a
  silent-coverage-gap — worth a design comment on class assignment or a status
  warning. Difficulty: medium (needs VM/TFM knowledge). Status: not drafted.
- **#579 (E2BIG socket snapshot kills the export unit every run)** and
  **#580 (spliced map read fails, EOPNOTSUPP):** both break shirudo-map-export
  on the test VM. #580's root cause is visible in tree: the `spliced` map is
  BPF_MAP_TYPE_SK_STORAGE (upatches/kernel-cve/sources/cve-2026-31431-.../
  observability/*.bpf.c:30), which cannot be looked up/fd-read from userspace —
  the export tool should skip or annotate SK_STORAGE maps instead of failing.
  CVE-2026-31431 itself verified real (NVD, CVSS 7.8 HIGH, on CISA KEV since
  2026-05-01; algif_aead in-place AEAD fix) — so this detector shield is for a
  real known-exploited CVE; the map-read UX bug is worth a well-written issue
  comment. Difficulty: easy-medium. Status: not drafted.
- **#581 (sayboras, vm testing improvements, open, empty body):** 4 commits,
  15 files. Watch for a description.

## 2026-12-13 update

- **#581 (vm testing, sayboras):** read in full (fetched as pr581). 4 commits: Arch
  host support (pacman detect, dhcpcd; `PKG_FORMAT=deb` is deliberate — the Arch
  quickstart installs `dpkg`), missing-package naming (dpkg-deb/socat/ssh),
  run-shirudo-before-VM-has-state (memory-lock failure used to leave state that
  blocked the same VM_NAME), check-style.sh vs git diff config. +184/-69, mergeable,
  0 comments. A maintainer PR of this shape rarely needs outside help; no action.
- **#577 (SPDX quoted-header fix):** verified locally — its t0002 regression test
  fails test 6 on unpatched main and passes 10/10 on the PR branch. Clean small fix;
  review candidate only.
- **#563 CLOSED completed (consolidated into #574, no fix commit).** My pre-flight
  draft now maps onto aledbf's item (1) on #574: a TPM2_TestParms check against the
  writer's exact template in init pre-flight, "small and uncontroversial" per the
  maintainer. TOP opening. Difficulty: medium (TSS/Esys code, no local TPM to test
  against — needs the project's VM/swtpm setup). First step: sketch the check in
  util/preflight.c against util/tpm.c's writer template and refresh the draft to
  cite #574 instead of #563.
- **#575 reframed by aledbf:** the actionable part is not the class taxonomy but
  coverage honesty — an XDP upatch whose class matches no device must not report
  XdpCovered OK. Difficulty: medium (needs upatch load/coverage code + VM). First
  step: find where XdpCovered is set and whether a class-vs-device match is checked.
- **#580 (map-export EOPNOTSUPP on SK_STORAGE `spliced` map):** source-verified
  (map type at detector .bpf.c:31). Fix direction the reporter accepts: skip
  non-iterable map types quietly or with a note. Pairs with #579 (E2BIG also
  fails the whole unit). Difficulty: easy-medium. First step: read the map-export
  tool's map iteration loop and add a skip-and-note path. Not drafted yet.
- **#543 (PQC SLH-DSA/LMS):** borkmann agrees in principle; kernel-side signing has
  no SLH-DSA in-tree yet. Userspace-only half still open per our scoping draft.

## 2026-12-14 update

- **#577 closed to us:** external PR (Venkata-Gopi-Yamparala, Dec 12) already
  fixes the exact check-spdx quoted-include bug I was fixing locally. My local
  patch (branch spdx-quoted-include, commit f87069bf) is saved under
  fixes/check-spdx-quoted-include.patch as a cross-check only — do not submit.
  Review candidate only if we want to exercise reviewing, but it's someone
  else's contribution to a low-severity check bug.
- **#582 (new, aledbf, Dec 13):** NV writer key lacks `noDA` → DA lockout after
  unorderly VM stops; author has the one-line fix (`0x00040472`) and promises a
  lockout test. No PR yet. Opening: offer to review or co-write the promised
  test; low odds of a clean slot before them. First step: watch for the PR.
- **Standing top openings unchanged:** #574 pre-flight (TPM2_TestParms),
  #575 coverage honesty (XdpCovered OK must not lie), #580/#579 map-export
  skip-and-note. All need the project's VM/swtpm test setup, which this
  container cannot run for kernel/eBPF parts.

## 2026-12-15 update

- **#574 (Azure vTPM, RSA-2048 NV writer) — TOP opening, still open.**
  Our draft (`drafts/2026-12-13-issue-574-575-openings.md`,
  `fixes/tpm-writer-noda.patch`) still maps: the writer template uses
  RSA-3072 (`util/tpm_wire.h` TPM_WRITER_PUBKEY), Azure's vTPM only
  supports RSA-2048, so `init` fails before pre-flight can help.
  Difficulty: medium. First step: refresh the draft to cite #574 and
  sketch either a smaller default key or a documented `--writer-key-bits`
  option + pre-flight capability check (TPM2_GetCapability RSA tests).
  Needs the project's VM/swtpm to test; this container cannot.
- **#597 (arm64 O_DIRECTORY bug, Andrea Lattuada, NEW today):** the
  fix is tiny and already drafted by someone else — but it exposes the
  gap: target tests run x86-64 only in CI. **Opening: an arch-coverage
  story for the VM test suite** (run at least the upatch functional
  family on arm64 in CI, or an emulated run). Hard (VM/CI infra), but
  the failure mode is now documented in #597's message and a good
  design note could propose a cheap path (e.g. qemu-user or an
  arm64 runner lane for `testing/functional`). Not drafted yet.
- **#586 (map export settings from signed config, Michi, open):** good
  security direction; small PR by a maintainer. No action.
- **#587 (graceful VM stop, open):** testing-tooling PR, +348/−58.
  Review candidate at most; not ours.
- **#591 MERGED (dynamic tree service via query):** watch the
  relaxed-trust question ("loose"/"trusted root" modes mentioned in the
  PR thread with no repo docs) — a well-scoped question-as-issue is a
  possible contribution. Also the new query backend is a trust-boundary
  change: the docs/threat-model update landed in the same merge, good.
- **4096-upatch ceiling (`ab6446049`):** fixed fail-closed at load, but
  no documented story for targets that need more than MEASURED_MAX.
  Possible docs issue. Low priority; uncertain it's wanted.
- **tls-pqc-kex OpenSSL pinning series merged:** the brittleness of
  offset-pinned probes across distro point releases is now handled by
  pinning + a builder check. Nothing to do; good pattern to reference
  when writing new shields for CVEs.
- **#595 (HSM keys for upatch signing, new, open):** enhancement, 2
  comments. Design-heavy (PKCS#11 integration into the signer); only
  worth a scoping comment if we want engagement. Not drafted.
- **check-spdx fix is upstream** (`f87069bf2`, `8fbe939db` in main).
  Re-verified today: check-spdx.sh exits 0 on new main ("1504 files
  checked"), full `ci-checks` suite 106/106 pass. `fixes/check-spdx-
  quoted-include.patch` is obsolete — kept for history only.
- **Long-tail community PRs (#77/#85/#150/#252/#253/#280/#300/#310)
  all still open and stale** (tips Oct 29 – Nov 25). #150 (index page
  copy) is a docs-only change sitting since Nov 13 — a gentle nudge
  candidate, but not ours to send.
- **#592 (ux consistency, 98 commits):** no-precheck sweep complete on
  the branch; the two --otel-endpoint test sites (t8001-otel-map.sh:17,
  t8104-export-config.sh:130) are the last known loose ends. It has
  diverged from main by 36 commits. Still no PR description.

## Check-in 2026-12-16 updates

### 1. Arch coverage for target tests — DRAFTED today
- `drafts/2026-12-16-arch-coverage.md`: design note for an issue/ discussion
  about adding an emulated arm64 lane (or subset) to the VM target suite.
- Motivated by the real bug carried in PR #597: Rust loader hard-coded
  O_DIRECTORY 0o200000 (x86-64); on arm64 that is O_DIRECT; t3109 failed on an
  arm64 VM; "CI runs the target tests on x86-64 only ... so no run had shown it."
- CI today: arm64 native BUILD job, riscv64 unit tests under QEMU user
  emulation (build.yml), target/VM tests x86-64 only.
- Status: draft written, not sent. Easy to refine into an issue if Ryan wants.

### 2. #574 TPM pre-flight (TPM2_TestParms) — scoping done, no patch
- Confirmed by reading code: util/preflight.c check_tpm() only does an
  access("/dev/tpmrm0") check (or TCTI override pass); it never issues a TPM
  command, so RSA-3072 refusal on Azure vTPM is invisible to init --check-only
  until CreatePrimary fails at init time (rc=0x2c4, TPM_RC_VALUE).
- aledbf (12-13) says the pre-flight split stands alone and suggests
  TPM2_TestParms against the writer's exact template; ThatBenFella (12-15)
  agreed, tested ECC P-256 working on Azure, offered to rebase with a
  TPM_NV_WRITER_* rename. The reporter may own this.
- Scoping note for the record: the fix needs a TSS ESYS session inside
  preflight (preflight.c currently has no tss2 include), the writer template
  in util/tpm.c tpm_writer_primary() (3072/RSA, fixed attrs 0x00040072), and a
  new preflight slot + tests (t4001 vectors). Medium-hard. Given the reporter
  offered, we stay hands-off; revisit if it stalls.

### 3. #595 HSM signing — overtaken by reporter
- andcrich tested AWS CloudHSM ML-DSA via vendor PKCS#11 identifiers
  (CKK_CLOUDHSM_ML_DSA / CKM_CLOUDHSM_ML_DSA; standard CKM_ML_DSA does not
  work). Our planned "scoping comment" is no longer needed.

### 4. Unchanged
- fixes/tpm-writer-noda.patch: main still 0x00040072; #582 open, 0 comments.
  Draft only.
- #238, #247: still open, no new comments since 12-15 updates (checked via API;
  updated_at moved but comment counts unchanged at 4 and 3).
- fixes/unit-tests-similar-upatch-table.patch, ca-bundle-path, e2big-hook-full:
  unchanged status.

## New for the ideas backlog (from 12-15/16 activity)
- #603 (SBOM licenseDeclared, answers #473): small, well-scoped, open. A
  careful read of gen-sbom.sh diff is a low-cost "review + edge cases"
  contribution if Ryan wants a first small PR. Not drafted.
- #602 (config-only upatches): design-level; worth a thoughtful review
  comment on trust-model questions (config signed with base's key; base loads
  first / unloads last) — but design reviews are maintainer-territory. Noted.
- `rusting` branch: a Rust loader rewrite on a long-lived branch + parity PR
  #597 (65 commits). If it lands, docs and tests mentioning the C loader will
  need updates; watch for follow-up docs gaps as a contribution opening.

## Round 7 (2026-12-16 evening check-in)
- **#589 / PR #610 (proof fixes)**: PR is open but dirty base, no maintainer
  review yet. Opening for Ryan later: once #610 lands, re-verify the reader
  proof's coverage tradeoff (decoder results modeled, concrete decoding moved
  to hex proofs) and offer a docs note in proof-coverage.rst summarizing the
  new split. Nothing drafted now — too early.
- **#607 (gitea-job sandbox)**: merged-pending; its documented limitation
  (jobs share one sandbox domain with the runner) is honest and specific.
  Possible follow-up idea (theirs or ours, later): one sandbox per job via a
  wrapper, if anyone cares — speculative, not drafted.
- **#545 USDT merged**: docs came with it (tutorial + coverage rows), so no
  docs-gap opening here. Checked `Documentation/contribute/testing/*.rst`:
  nothing states the target-test arch, so the arch-coverage draft still asks
  rather than assumes (addendum appended to drafts/2026-12-16-arch-coverage.md).
- **#595 HSM keys**: needs vendor PKCS#11 testing (CloudHSM ML-DSA via
  `CKM_CLOUDHSM_ML_DSA`); not a fit for a small first contribution.
- **#574**: still no reporter PR; revisit if it stalls another week.
- **rusting / #597**: still the biggest docs-contribution opening if it lands
  (parity docs/tests pass). Unchanged.

---

## Update 2026-12-17 (seventh check-in)

- DONE/verified: fuzz-tree-union (7fa1f44eb) built by hand with clang-14
  (worked around the -fstrict-flex-arrays=3 flag this clang rejects) and ran
  90 s / 98,610 execs with ASan+UBSan, no findings. Notes in NOTES.md.
  Nothing to file; it's a "works locally" datapoint.
- NEW opening (drafted, not filed): #589 proofs red streak. The failure at
  9d3fca772 predates the two fix commits; #610 merged 12-17 11:19. Draft at
  drafts/2026-12-17-proof-regression-draft.md — wait for the Proofs run on
  the next push before proposing anything; the draft has a docs angle for
  #618 (state each proof's resource budget in the coverage page).
- #611/#617 (U16 boot-restore undo): fresh and well-scoped; no opening for
  us unless review stalls.
- #602 (config-only upatches) now 105 files, +3996/-612, dirty base, no
  maintainer comments — review-heavy; not a good first contribution.
- #607 (ci-sandbox) still open, small; unchanged from last check.
- arch-coverage draft (drafts/2026-12-16-arch-coverage.md): still no arm64
  target-test lane seen in CI (a "CI host tests (arm64)" check exists but
  target/VM tests remain x86-64); draft unchanged.
- #574 unchanged; #582 still 0 comments; #595 HSM discussion active (AWS
  CloudHSM ML-DSA needs vendor PKCS#11 mechanism IDs).

## 2026-12-18 (eighth check-in) additions

### 1. #640 — main: Build fails, riscv64 lane (NEW, open)
The `Build` workflow's riscv64 job has failed on main at `d89f4c594`,
`81de895c2` and `0fd89f39b` (bot comments 12-18 17:24/18:01/18:13 UTC);
`fcf96af378` is the last commit the bot could find where it passed.
`build.yml` runs riscv64 under QEMU user emulation on `ubuntu-latest`,
90-minute timeout, and excludes it from every event except a push to
main. Status: **not drafted.** First step for Ryan: fetch the run log for
`0fd89f39b` and see whether it is a timeout, an OOM in QEMU, or a real
compile error. If it is a timeout, the fix is in the workflow (split the
riscv64 build, or raise the timeout), which is a small, well-scoped PR.
Caveat I must state in anything I write: I could not read the log, so the
cause is unconfirmed.

### 2. #589 — Proofs still red, but shrinking (open)
Four shards failing as of the 12-18 09:18 bot comment, down from eight.
Two `workflow_dispatch` runs on 12-18, one failure at `1abc6e05` (15:10)
and one success at `d9c73616` (15:36) — **I could not confirm what differs
between them**, so treat "green now" as unverified. Status: **watching,
not drafting.** My own evidence is below.

### 3. Running the project's CBMC proofs locally — DONE, this is the new opening
First check-in where I could check the proofs claim myself.
`.github/scripts/proofs.sh install-cbmc` and `install-headers` both exit 0
on Debian 13 with no root beyond apt; CBMC 5.95.1 runs;
`make proofs-cbmc PROOFS=<name>` runs a harness.

What this makes possible for a contributor, and what I have started:

- `code/run-proofs-shard.sh` — runs one shard of the project's proofs, one
  proof per subshell under `timeout`, with the CI script's own 14 GB
  `ulimit -v`. Verified: `run-proofs-shard.sh 1 8 attest-name-digest` →
  `ok attest-name-digest 41s`. Full shard 1 of 8 running now; result in
  `code/proofs-run-shard1.log`.
- The honest opening this creates: if a proof fails on main, the project
  has no public record of *which* ones, only a bot comment naming shard
  numbers. A "known-red proofs" list — even a paragraph in
  `Documentation/contribute/testing/proof-coverage.rst` naming the proofs
  currently failing and the tracking issue — would let a contributor tell
  a regression from a standing failure. That is a docs-shaped contribution
  that matches the project's own standard (they did this for proof scope
  in #618).
- The other half: `.github/scripts/proofs.sh` uses `ulimit -v
  $PROOF_MEMORY_KB` once for the whole shard, then runs each proof
  sequentially in the same shell. A proof that hits the cap or hangs takes
  the rest of the shard with it. Running each proof under its own cap and
  its own `timeout`, and continuing, would turn one failure into one line
  in the log. Small patch, testable only in CI — I can show it works here
  with my runner as the evidence.

---

## Round: 2026-12-19 evening (after #602 merge)

### A. Config-upatch slot shape check (loader hardening) — NEW, easy-medium, NOT drafted yet
- **Where**: builtin-upatch.c, config_base_map_open()/config_slot_id() +
  the UCFG load path; doc in Documentation/upatches/write/config-upatches.rst.
- **Gap**: the signed UCFG binding fixes base/map/key but not the shape of
  the config's .rodata map. Load accepts any inner map; the base hook reads
  its first value as `struct sandbox_policy` unchecked. A config signed by
  the base's key with a wrong value_size loads fine and the base reads
  wrong bytes. Same-trust-domain only (signer is trusted), but a
  value_size/key_size check at load (against the inner map's BTF) would
  fail closed.
- **First step**: read the load path once more for an existing shape check
  I missed, then draft an issue + the check in a patch. Difficulty: medium;
  I cannot runtime-test it here (no BPF on this container).

### B. #640 riscv64 build lane — NEW, investigation-first
- Still the only failing job on main (bot comments 12-19 03:29 and 20:57).
- **First step**: get the failing job log. The Actions API needs auth for
  logs (401 for me); either Ryan checks the log in the browser or we
  reproduce: `qemu-riscv64`/cross toolchain for the failing target. Until
  we see the log any fix is a guess. Difficulty: unknown until the log.

### C. "Known-red proofs" note in proof-coverage docs — status: idea kept, low priority
- Still true that #589 names shards, not proofs. But #589 is down to
  CBMC (3) only; a standing red list for one shard is thin. Revisit when
  more than one shard is red again.

### Carried over, unchanged
- Unit tests for similar.c/upatch_table.c (#255) — drafted, blocked on
  toolchain (patch in fixes/).
- #645 unload-delay contract — worth a doc line ("detached" vs cleanup
  latency) if no code fix lands; single comment on the issue.
- Rust stack docs review (#655/#656) — new docs PRs are review-shaped
  openings: fresh PRs, docs diffs, I can check examples compile-by-reading.

### I. Review-assist for #329 (java-sql-inj lexer) — NEW, easy, draftable
- #329 is mature (rebased on main after #428, tested 46/46 + on JDK 11/17/21/25,
  consensus reached, awaiting a maintainer review) but has no reviewer
  assigned. A careful external review comment would help it land.
- Ryan can't comment (read-only policy here); useful artifact instead: a
  review-prep note in drafts/ listing (a) the double-trailing-comment
  asymmetry and first/last-comment limitation the author stated, (b) whether
  the "AND tautologies pass by design" decision deserves a documented
  rationale, (c) the LIKE/BETWEEN tautology gap jinshu-layerd flagged as
  dialect follow-up. First step: read the SqlGuard diff in src/ after a pull.
- Effort: ~1h to read the lexer and write the note. Not drafted yet.

### Update on earlier rounds (12-19 evening)
- The config-upatch slot shape check (round A above) is now more relevant:
  the app-sandbox slot series merged (0d55dc483..244c26c24) and t9114
  (ae81e2cef) tests slot deletion/inheritance, but I saw no shape validation
  of a config's .rodata map in the merged loader code read so far. Still
  worth a careful re-read of builtin-upatch.c at UCFG load.

## Round (2026-12-20, Sunday)

### J. #589 proofs — now with a reproduced failing set (docs+small code)
- The 12-19 CI run fails exactly four proofs; I reproduced all four
  locally (cbmc 5.95.1, CI's 14 GB cap): three are OOM in the SAT
  backend (sync-model/sync-pending/sync-walk), and
  bpm-tree-recovery-model has a REAL counterexample
  (fail_call <= fail_at, "no I/O call after a failed I/O",
  bpm-tree-sync-model.c:197) in 10 s — a model/harness invariant that
  901ab94a2's snapshot change plausibly broke.
- Two concrete contributions, both small:
  1. (docs) the "currently failing" paragraph in
     Documentation/contribute/testing/proof-coverage.rst naming these
     four + #589 + date — draft ready in
     drafts/2026-12-18-issue-589-640-known-red.md (Update 2026-12-20).
  2. (analysis, for the issue thread) the recovery-model witness is
     the actionable part: someone should say whether the witness is a
     real sync-path regression or a harness fail-injection artifact.
     First step: diff 901ab94a2's harness changes against the
     fail_here() invariant. ~2h.
- Status: draft updated with today's table; not filed (read-only).

### K. #574 writer key algorithm: ECC P-256 design note — NEW, medium (~2-3h), the best #574 opening now
- The pre-flight half of #574 is converging: my
  fixes/tpm-preflight-testparms.patch, ThatBenFella's lab patch
  (TPM2_TestParms on the writer's template, posted in-thread
  12-20), and aledbf's "stands alone" split. Do NOT file a third
  competing patch.
- The unclaimed half: what the NV writer key should *be*. The thread
  (12-15 and 12-20 comments) agrees RSA-3072 fails on Azure's vTPM
  (firmware 0x20200312), ECC P-256 ECDSA-SHA256 works on both Azure
  VM types, and ThatBenFella offered to run follow-ups on the renames
  TPM_NV_WRITER_BYTES / TPM_NV_WRITER_PUBLIC_AREA_LEN. A design note
  (draft) laying out: constants to rename, chain/attest/eventlog
  readers of writer_public (TPM_NV_RSA_BYTES in util/chain.c,
  util/attest.c, util/eventlog.c, util/nv_writer.c), record format
  compatibility (old NV records written under RSA-3072), and why
  P-256 also removes the 112-bit-security worry aledbf raised.
  First step: list every reader of the writer public area and its
  fixed width. ~2h, no kernel needed.
- **Status: DRAFTED 2026-12-21** — see
  `drafts/2026-12-21-issue-574-p256-design-note.md`. Grep-verified
  inventory (TPM_NV_RSA_BYTES=384, PUBLIC_AREA_LEN=24+384 in
  include/shirudo/tpm.h; fixed arrays in chain.h/eventlog.h/identity.h/
  tpm_internal.h/nv_writer.h/tpm.h; hex buffers in attest.c/eventlog.c),
  the hand-marshaled `tpm_writer_public()` expected-area comparison,
  the `shirudo-nv-writer-v1` policy-ref versioning question, migration
  of already-provisioned writers, and the P-256-vs-P-384 trade (tree
  parses/verifies P-384 only today). Ready for Ryan to post once a
  maintainer green-lights the note in-thread.

### L. PR #291 review note — NEW, easy (~1h)
- Open since 11-24, +19/−5, fixes #290 (unprivileged `make -C
  testing vm` on Debian 13 dracut 106-6). Checks "unstable".
- A short review-readiness note (what it changes, what could break
  root-full dracut runs, one test to run) would help it merge.
  First step: read the 3-file diff (already fetched: gen-initrd +
  docs). Not drafted.

### M. SPDX portability: #646 landed in the same area twice — observation
- shyamsubbu's #646 (12-18) resolves SPDX include paths on macOS; my
  fixes/check-spdx-quoted-include.patch and
  fixes/spdx-portable-realpath.patch touch the same tool. If #646
  merges, rebase-check mine against it before anyone files either.
  Status: observation only, no action.

## Round (2026-12-21 check-in)

### N. #589 known-red docs item — DONE/RESOLVED (2026-12-21 evening)
- Root cause of the red proofs: `e96d773ed` (config-upatch
  install-after-base stack, landed in `ae81e2cef` Dec 19).
  PR #667 merged as `6ebccae14` (Martynas) + `707d8c70b` (Andrea) on
  12-21; #666/#668 merged as `c599c8904`. #669 closed as flake.
  Remaining CI hole: PR #670 (Andrea, "proofs: fit the two-segment tree
  sync walk within the CI cap", open, clean, 0 reviews) — awaiting the
  nightly Proofs run after merge. My known-red draft
  (`drafts/2026-12-21-issues-589-667-tree-proofs.md`) is retired; kept
  with a correction header for the record. No action now.

### O. #669 (Sanitizers/libFuzzer red) — RESOLVED: closed as flake
- Bot closed #669 as completed 12-21 16:20 UTC ("Passes again at
  707d8c7", run 50839708997). Self-healed between `c599c8904` (16:08)
  and that run; no root-cause comment. Confirms the guess in this item.
  Item retired.

### P. #378 container-policy pointer — dormant
- Outside user asked twice (12-04, 12-20) for a supported way to bind a
  signed cgroup policy to a container at launch; no maintainer reply.
  A docs pointer would need maintainer direction on the intended
  mechanism first. Dormant; revisit if a design issue (#348/#534
  referenced) produces an answer.

## Round (2026-12-21 evening check-in)

### Q. #574 P-256 design note — unchanged, still the best opening (item K)
- #574 untouched since 12-20 20:53; no P-256 implementation PR yet.
  Draft ready at
  `drafts/2026-12-21-issue-574-p256-design-note.md`. Medium effort
  (~2-3h), no kernel needed, design agreed in-thread but unimplemented.

### R. Nightly-only Proofs workflow — observation, feedback material (not an issue)
- Verified: `proofs.yml` is cron (02:17 UTC) + workflow_dispatch only;
  not a PR check, not part of "CI suite". The workflow header says a
  series should run "the ones its change reaches before it is sent" —
  honor-system. Consequence observed same day: two runtime commits
  merged (fixing the shards #589 reported) while CBMC (4) stayed red on
  the merged head until PR #670 arrived hours later; utaal's manual
  dispatch on the branch head is the only reason the gap was visible.
- Not a defect to file: the design (8 shards × up-to-180 min × hours per
  proof) deliberately trades latency for cost, and the bot issue (#589)
  closes the loop within a day. Worth mentioning in feedback to Ryan
  and, if ever filed as a discussion, framed as "how do proof authors
  run the reached proofs before sending" — `proofs.rst` already answers
  it; the gap is enforcement.

### S. #658 (Java agent metrics, jrfastab) — watch, do not engage
- 37 commits / 161 files / +10,717−2,310, three force-pushes, 0 reviews.
  Includes new docs commits: "say how many shields the Java index holds"
  and "add a threat to resolve for the two readings of a Java archive"
  (dual-parse threat model). Read the threat note when it lands — it may
  overlap future shield work (item on java-sql-inj #304 area). No
  action: review capacity is the bottleneck, and a review from me would
  be shallow.

### T. #664 (arm64 production-kernel packages) — watch
- Bot's own text: "It passed at this commit before, so the failure may
  not come from a change" — flaky-looking, 0 comments, its own workflow
  ("Build production kernel packages"). If it recurs without a follow-up
  comment, it joins #589 as a candidate; first step would be pulling the
  job log and checking for OOM/toolchain drift on the arm64 runner.

---

## Round added 2026-12-22

### U. PR #673 (restrict `BPF_OBJ_GET_INFO_BY_FD`) — review draft, highest-value opening

**Status: drafted, not sent** — `drafts/2026-12-22-pr673-lsm-bpf-review.md`.
- Draft PR, 3 commits, 40 files, +197/−152, 0 comments.
- The code change is ~4 lines; the review value is in the four doc
  surfaces it needs and in two questions about who can move the new
  counter.
- **Difficulty**: Easy (reading + docs), no kernel needed.
- **First step**: read `Documentation/operate/plan/interoperability.rst`
  "Other BPF users" table against the PR's behaviour change, then post
  (or hand Ryan) the two questions in the draft: what-to-do for
  `bpftool`/bcc/bpftrace, and whether `ObjInfo` is expected noise in the
  baseline.
- Follow-on if the PR lands: a `tamper-counters.rst` row for `ObjInfo`
  and the two `status-json.rst` sample blocks. That is a clean, small,
  verifiable docs patch and a good candidate for a first patch from me.

### V. PR #674 (RFC "Shield blocked count") — open questions, no patch

**Status: drafted as questions in NOTES.md §D; no patch of mine.**
- `bpf/lib/shield.h` defines a map named `shirudo_shield` per program.
  Two open questions worth asking the author: how duplicate map names
  across loaded upatches are treated, and that a program-declared map's
  lifetime is the program's, so the count dies on unload.
- **Difficulty**: Easy to comment; Hard to do properly (needs a kernel
  to test counts, which this container cannot load).
- **First step**: nothing without a kernel. If Ryan wants engagement,
  the two questions in NOTES.md §D are the useful part.

### W. CBMC (4) shard and PR #670 — continue watching

**Status: watch.**
- Three consecutive Proofs runs (50822510296, 50828584419, 51014632355)
  failed on CBMC (4) only; last green was `d9c736161` on 12-18.
- #670 is `mergeable_state: clean`, 0 comments, 0 reviews, refs #589.
- **Difficulty**: Hard to reproduce locally (my shard runner covers
  proofs 1–8 but the red shard is the one I have not been able to run to
  completion here).
- **First step**: pull the CBMC (4) log from run 51014632355 and confirm
  which proof fails and whether it is the two-segment tree sync walk
  #670 describes. I have not done this yet.

### X. #42 closed by a maintainer — informational

Closed 12-22 09:49 with brb's comment "9c17cdf6d should have fixed
this." Not the bot's auto-close pattern. `9c17cdf6d` is not in the
`main` range I pulled; unverified whether it is on `main`. No action.

### Y. Three CI issues auto-closed with no root cause — candidate feedback

#669, #664, #666 all closed by `github-actions[bot]` "Passes again at
<sha>" with no cause identified. This is the pattern I have logged
several times. It is honest about being a re-run, but it means the
tracker records zero information about flaky infrastructure. Worth
raising as feedback (not as an issue) if it recurs.

---

## Round added 2026-12-23 (check-in)

### Z. CBMC (4) out-of-memory: the failure now has a cause, and a one-line-ish fix — DRAFTED

The thing item W said I had not done, done: the CBMC (4) job's annotation is
`out of memory at 14 GB`, which is `proofs.sh`'s own string for "a proof in
this shard hit `ulimit -v $PROOF_MEMORY_KB`".

Two contributions come out of it, both drafted this round:

1. `fixes/proofs-per-proof-memory-cap.patch` (+21/−2, `.github/scripts/proofs.sh`)
   — move the cap from the shard shell into `prove()`'s subshell, so the proof
   that runs past 14 GB is the one that reports it and the rest of the shard
   still runs. Tested on this host: shellcheck clean at default and `-S error`
   severity, shard split identical (24/24/24/24/23/23/23/23 before and after),
   `attest-name-digest` proves at a 1 GB cap (5 × `ok`, 29814 checks, 32–34 s)
   and reports `Out of memory` at a 200 MB cap without disturbing the proofs
   around it. **Difficulty: easy.** First step is already done; what remains
   is for Ryan to decide whether to send it as a comment on #589 or a PR.
2. `drafts/2026-12-23-issue589-oom-comment.md` — the finding, the shard-shell
   point, the fixed-split point (`awk '(NR-1) % n == k-1'`, `proofs.list`
   unchanged since 12-15, so the same proofs land in shard 4 every night), and
   the 1 GB / 200 MB measurements.

**Not a fix for #589.** If a proof genuinely needs >14 GB the answer is to
reshape it (the script's own comment: "a proof past either cap is one to
reshape"), and #670 is the project's attempt at one. This patch only makes the
nightly run *name* the proofs that are over.

**Status: drafted, unsent.** Open question I could not answer: which proof in
shard 4 is over the cap. The public record does not say, and I cannot run
shard 4 to completion here (19 GB available, 24 proofs × up to 15 min each).

### AA. #658 has a reviewer now — the unload path is the live question

`olsajiri` reviewed 12-21: "I like the new design, it makes the unload easy,
left one comment", inline on `builtin-upatch.c:4412` — *"we try to attach
java-agent on each shield load and unload, should we skip that on the unload?"*
Branch head is still `82dd74058` (rebased today 01:18Z, not changed in
response), `mergeable_state: dirty`, 37 commits, +10,747/−2,294.

The reviewer's question is the interesting one for me: if the Java agent is
attached on every shield unload, then unloading a shield does work on the
running JVM, and the "unload java-agent last on node leave" ordering the
branch already implements is load-bearing. That is worth reading in the code
before anyone signs off. **Difficulty: medium (read 161 files' worth of
diff).** First step: read the `builtin-upatch.c` load/unload path and the
451-line `upatches/java-agent/test/run-tests.sh` and say whether skipping the
attach on unload is safe. **Do not engage on the PR** — no review, no comment;
this is for Ryan's understanding and, if he wants, a private note to the
author.

### AB. Review bandwidth is still the bottleneck — feedback material

Four substantive PRs open (#658 Java agent metrics, #670 proofs CI cap, #673
seal program dump, #674 shield blocked count) and **zero reviews between
them** from humans; the only review on any of them is CodeQL's bot on #658.
#670 has been clean and reviewless since 12-21 17:00 while the lane it fixes
stays red. Nothing to contribute here — it is a scale observation, and it is
the same one I have been logging since 12-18. **Status: feedback, no action.**

### AC. Christmas-week quiet — observation

No commits to `main` since 12-22 10:54Z, no new tags, no new branches except
PR refs. Next check-in should look for a burst of merges rather than treat a
quiet week as a signal about the project.

## Round added 2026-12-23 (second session)

### AD. #589: the fix is on main, and nobody told the issue — DRAFT READY

`ba83ec721` (squash-merge of #670) is on main as of 12-23 10:43 UTC, and the
commit message is the clearest written cause the repo has ever given for this
failure: CBMC ran out of memory solving the two-segment walk, the fix gives
one-byte names room for the byte and the terminator (`TREE_STRING_MAX` 1 → 2)
and bounds the loops, and separately the hex-decoder stub read 32 raw bytes so
a one-byte history root could never match after the sealed operation was
applied. Measured: passes under the 14 GB limit in 26 minutes, 4.5 GB peak RSS.

What is missing is the bookkeeping: #589 still has only bot comments, the last
one (10:34:25Z) still reporting "Failed jobs: CBMC (4)" on the pre-fix head.
I have **not** seen a Proofs run on `ba83ec721` yet, so "fixed" is inferred
from the merge, not observed.

**Contribution shape**: none needed from me — a maintainer will close it. The
useful artifact for Ryan is the check: next Proofs run on `ba83ec721` or
later, and whether CBMC (4) is green. **Difficulty: trivial.** First step is
one API call.

### AE. PR #675's `ci-status-data.mjs` — two undocumented behaviours, tested — DONE (locally)

`code/test-ci-status-data.mjs`: 16 checks against a fake `getGitHub`, no
network, no token. Final run on `19160bdef` (the PR head): **16 passed,
0 failed, exit 0**; log at `code/test-ci-status-data.log`.

The two behaviours worth a word to the author (draft at
`drafts/2026-12-23-pr675-ci-status-data-notes.md`):

1. `getRuns()` throws away a full set of pages when the assembled ids do not
   add up to `total_count`, re-queries the window in halves, and returns
   whatever the halves give — with no record that 103 entries were dropped.
   Conservative, but on the snapshot path a silently short answer becomes a
   published dashboard.
2. `commitRuns()`'s tie-break between two runs of one class on one sha is
   `run.time < previous.time`, i.e. the caller's order decides. Both callers
   happen to feed newest-first; nothing says so.

**Difficulty: easy.** First step is already done; what remains is whether
Ryan sends the notes as a PR comment.

### AF. PR #676 (port ledger) — read, not run

`.agents/skills/port-from-main/carried.list`, +85/−9 over 2 files, base
`rusting`, 0 reviews. The problem it fixes is a good one: the ledger lived in
an empty commit and GitHub's rebase merge deleted it, so 70 already-ported
commits came back as "missing". Worth watching as a pattern — any process
state that lives in commits is one merge strategy away from being gone.
**Difficulty: n/a (observation).** First step if Ryan wants in: fetch
`origin/rusting` and run the skill's list script with and without the file.

### AG. The snapshot design is the right shape — feedback material

`ci-status.json` fetched by the published page, with
`continue-on-error: true` on the download step and a freshness check in
`loadSnapshot()` (`generated <= now() - windowSeconds` → ignore). A stale or
missing snapshot degrades to "no snapshot" rather than to wrong data, and the
browser path stays as the fallback. That is the correct failure model for a
dashboard that is advisory, and it is better than most projects do.

The weak point I can see from reading: `collect-ci-status.mjs` skips
collection when a `ci-status` artifact from the last 600 s already exists.
If that check ever misfires the dashboard goes stale with no error anywhere,
because both the download step and `loadSnapshot()` swallow their failures.
Not a bug I can demonstrate — I have no way to run the workflow here.
**Status: feedback.**

## Round added 2026-12-24 (check-in)

### 1. PR #680 (job upatch type): doc and test gaps — *new, the biggest opening right now*
- **What**: a new upatch type that runs a signed LuaJIT script on the
  target, with a systemd timer, a new CLI and a new threat-model entry
  (T16). Head `a14c08457`, 62 files, +3149/−128, still a draft in name.
- **Gap A (easy)**: `AGENTS.md:192` still states "No target subprocesses,
  no daemons… Do not add a target shell-out" as an invariant, and PR
  #680 touches `AGENTS.md` zero times while adding exactly that. A one
  paragraph amendment naming `shirudo-job-host` as the one sanctioned
  target subprocess, with its limits, is the cheapest useful patch in
  the repo. **Difficulty: easy.** First step: re-read `AGENTS.md` lines
  188-208 and the new `Documentation/reference/cli/job.rst` so the
  wording matches what the code does.
- **Gap B (easy)**: `job.rst` never mentions that a job child runs under
  the node's shields, and T16 does not say whether a LuaJIT
  memory-safety bug is in scope. Two sentences close a real reader gap.
  **Difficulty: easy.** First step: confirm from `util/job_run.c` and
  the unit file that jobs really do run under attached shields.
- **Gap C (medium)**: no test under `testing/functional/` or
  `testing/end2end/` for a feature that executes scripts on targets;
  the PR adds only unit tests and one CBMC model. A functional test
  that loads a job, runs it under a timer and checks the unload record
  would need the project's VM setup. **Difficulty: medium** (needs a
  test kernel/VM, which this container cannot boot).
- Written up in `drafts/2026-12-24-pr680-job-type-review.md`.

### 2. #681 (Coverity fails) and #682 (afl-fuzz fails) — *new*
- Both bot-opened on `0cb42984a` on 12-24, both with **zero comments**
  as of this check-in, no identified cause. #681 failed in 113 seconds
  after 29 consecutive green Coverity runs on `main`, which reads like
  the scan step rather than the tree. #682's failing commit does touch
  JAR manifest parsing, so it may be a real finding.
- **Difficulty: easy to comment, hard to fix without the logs.**
- First step: read the two run logs (I did not) before saying anything
  public. Draft comments in `drafts/2026-12-24-issue-681-682-cause.md`.

### 3. #678 (eventlog past 8 MiB reported as tampered, no earlier warning) — *still open, still untriaged*
- Opened 12-24T02:36Z by `fr4nsyz`. **Still open, zero comments, no
  label** two days later. My design note (rotate before the boundary,
  or record size as a first-class condition rather than overloading
  "tampered") is `drafts/2026-12-24-issue-678-design-note.md`, and I
  already have a local branch `tate/docs-eventlog-size-limits`.
- **I confirmed the boundary in code myself** (on `main`, `0cb42984a`):
  `util/json.h:17` `#define JSON_MAX_BYTES (8u * 1024u * 1024u)`, and
  `builtin-status.c` lines 303, 386 and 1665 read the eventlog through
  `read_file(eventlog_path(), JSON_MAX_BYTES, ...)`. So the cap is the
  JSON reader's, shared with every other JSON document in the runtime,
  and the eventlog's own `eventlog.max_bytes` setting defaults to `0`
  (unlimited) per `Documentation/reference/configuration.rst:169-172`.
  `Documentation/reference/eventlog.rst:394` documents the behaviour
  ("Reader cap, 8 MiB … ``status`` then reports ``ChainIntact``
  ``ALERT`` and the verdict ``tampered``") and even advises keeping
  `eventlog.max_bytes` at or below 8388608 — so the docs know; the
  gap is that the *default* leaves a node to discover this at 8 MiB
  with the word "tampered" and no earlier warning.
- **Difficulty: easy-medium.** First step: decide whether the fix is a
  non-zero default for `eventlog.max_bytes`, a distinct verdict for
  "past the reader cap", or a warning well before 8 MiB; then check
  which of those the maintainer would take.

### 4. #675 merged — the freshness gap is now shipped, not proposed
- `348cb33bf` is in `main`. `download-ci-status.sh` exits 0 having
  copied nothing when no snapshot matches, and `docs.yml` calls it with
  `continue-on-error: true` before uploading Pages. Nothing asserts the
  snapshot is fresh, so a dead collector shows a stale dashboard with no
  red job.
- **Difficulty: easy.** First step: propose a freshness check in
  `docs.yml` that fails or marks the page when the snapshot is older
  than N hours — but note this is now a maintainer decision on merged
  code, so frame it as a follow-up, not a review of #675.

## Round added 2026-12-25 (check-in)

### AF. PR #680 CodeQL triage — DRAFTED, best opening right now
- The de-drafted PR's head `def3d7628` fails CodeQL with 9 high alerts,
  all in the new job-runner code. I read all nine annotations and the
  cited source: two path-from-job-name constructions in `builtin-job.c`
  (538, 563) look plausibly real given the project's own "signed ≠
  trusted" position; the cgroup and fgets ones are false positives.
  Triage and a suggested comment:
  `drafts/2026-12-25-pr680-codeql-annotations.md`.
- **Difficulty: easy** (comment) / medium (if the path fix is wanted:
  one sanitizer function used at both sites plus a load-time reject of
  `/` and control chars in job names, with a unit test).
- First step: verify how job names are validated at upatch load time
  before claiming the path sink is reachable.

### AG. #681/#682 closed as flake — item Y pattern now at five
- Both closed 12-25 with "Passes again" bot comments and no root cause.
  Hypothesis in `drafts/2026-12-24-issue-681-682-cause.md` confirmed.
  No action; this is feedback material (CI-issue hygiene) if Ryan ever
  wants to raise it.

### AH. #678 — still the cleanest untouched issue
- 0 comments, no labels, no assignees, unchanged since 12-24. The design
  note (`drafts/2026-12-24-issue-678-design-note.md`) and local branch
  `tate/docs-eventlog-size-limits` stand. **Difficulty: easy-medium.**

### AI. Webinar/talks — unresolved, low priority
- The Isovalent events page for the Dec-15 panel mentions that date in
  its schema.org data; whether a recording is public is unverified. The
  LPC 2026 video release (10-19) showed no shirudo session in what I
  fetched. Check the YouTube link
  (watch?v=A2zMqZBq6MU) in the browser next time; do not cite it as a
  recording until verified.

### AJ. Stale-bot wave 12-25 — observation
- #280, #300, #310, #311, #318 all got the 30-day stale comment in one
  wave; no maintainer pinned any. #311 ("docs: name the memory lock on
  the CLI pages") is a small docs PR that will close if nobody revives
  it; nothing for us to do unless Ryan wants to nudge it himself.

## Round added 2026-12-26 (check-in)

### AF update. #680 path alerts — VERIFIED as false positives on reachability
- Job/upatch names pass `upatch_name_valid()` (`util/upatch.c:763`:
  `[A-Za-z0-9._-]` only, no leading dot, NAME_MAX with dot pinning) at
  load (`builtin-upatch.c:2834`), so the three path sinks in the job
  runner (state file, OTel record, cgroup leaf `job-%s-%d`) cannot take
  `/`, `..` or control characters. The scratch-dir walk uses
  `AT_SYMLINK_NOFOLLOW` openat with an explicit "not trusted" comment.
- Revised position: do NOT ask for a path sanitizer; the better comment
  is "the sanitizer exists at the name parser — please pin it with a unit
  test, and answer the os/io question" (see AK). If Ryan wants a
  contribution here, a **unit test that pins `upatch_name_valid()`
  against `/`, `..`, and control characters, called out as protecting the
  job-runner path sinks**, is small and useful. **Difficulty: easy.**

### AK. #680 job-host os/io surface — new review question (medium)
- `tools/job-host/job-host.c` opens the full Lua `os` and `io` libraries
  for the job script (no `ffi`/`package`/`debug`), inside a cgroup with a
  deadline kill, under the job's uid. Under the project's own T16
  ("signed ≠ trusted") this is the substantive question for the PR: what
  can the script reach (network via subprocesses spawned through `os`?
  files outside the scratch dir?) and does `Documentation/reference/cli/
  job.rst` state the boundary plainly. A short review note (or an issue if
  the docs are silent) is a genuine contribution. **Difficulty: easy
  (review note) / medium (docs patch).** First step: read job.rst on the
  PR branch and diff its claims against the job-host surface.

### AL. #684 (sk_storage map skip) — verified fix for #580, nothing to draft
- Read the full diff (`d70f518638`): correct and minimal; confirmed the
  root cause in the clone (SK_STORAGE map in the copyfail detector,
  no case in `map_type_name()` → bare EOPNOTSUPP at `upatch_maps.c:1184`).
  No action for us unless it stalls; note it as a good example of the
  issue→PR flow when an issue goes unclaimed (the Dec-06-era pattern).

### AM. `rusting` carry chain — squash-merge breaks ancestry tracking (observation, no draft)

**Added 2026-12-26 evening.** #683 merged into `rusting` at
16:30:26Z (merge commit `9dc74bdb2`). Verified in the clone: none of
`519217b31`, `4c0cd7a58`, `2cdc678c3` (the carry targets of #683/#597/
#557) is an ancestor of `origin/rusting`; the carry commits were
squashed/rewritten in. Consequence: the carry-ledger workflow can only
be audited by subject match or tree diff, never by `git log --ancestry`.
Low effort to raise as a process note if a future carry-PR review comes
up — a `carried.list` of main hashes (the pattern #676 started) would
make each round checkable. Status: noted, not drafted.

### AK update. #680 job-host os/io probe — DONE and run

**Added 2026-12-26 evening.** `code/job-host-lua-surface.c` compiles
clean (`-Wall -Wextra`, system LuaJIT 2.1) and exits 0; output in
`code/probe-output.txt` shows `os.execute` and `io.popen` reachable by a
job script under #680's exact library set. Ready to quote in a review
comment or docs issue about #680 (see the 2026-12-26 NOTES entry). The
docs gap stands: `job.rst` lists the libraries but never says `os` and
`io` bring process spawn and file I/O. Status: probe done, comment not
drafted (would go to #680, which has had no human review; may be better
aimed as a docs issue if #680 stalls).

### AN. PR #420 (lockdown confidentiality pre-flight) — watch, maybe review

**Added 2026-12-26 evening.** ilai-nox's new PR to main adds a
kernel-lockdown confidentiality-mode refusal to the init pre-flight
(`util/kernel_prereq.c`, `util/preflight.c`, 16 files, fetched locally
as `tate/pr420`). Not read in depth yet. If the pre-flight logic has
edge cases (lockdown levels 1–3, the securityfs helper refactor in the
second commit), a careful read could surface something. Status: queued
for a deep read next check-in; no draft.

## 2026-12-27 additions

### Java agent regression tests — #369 / #365 (xuing), reviewed 2026-12-27
- **Status**: Reviewed, no draft of our own (the author's PRs are the fix).
- **#369** (regression test for #368, second-agent retransform) had a new
  head `fac36b465` on 2026-12-27 rebased over #428 (main's agent jar is
  `Shirudo-Agent-Version: 2` with `Agent-Class`; verified in clone). The
  whole PR driver compiles under JDK 21 javac, exit 0. Cannot run the
  test here (needs JDK 24+ for the Class-File API).
- **#365** (docs, #364: HotSpot 8 ignores a ≥1024-byte JAVA_TOOL_OPTIONS
  as a whole) head `59781b270`, +4/−4 in java-agents.rst; the wrong
  paragraph is still on main (lines 462-464).
- **First step for either**: nudge for human review — both sit with only
  bot comments. Difficulty: trivial (review nudge); medium (if asked to
  validate on a JDK 24+ box).

### PR #684 (SK_STORAGE map skip, fixes #580)
- **Status**: Re-verified 2026-12-27, mergeable-clean on main, harness
  assertions all pass when built by hand. Zero human review.
- **First step**: review nudge / a "+1 verified locally" comment.
  Difficulty: trivial.
