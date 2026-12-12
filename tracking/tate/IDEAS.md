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
