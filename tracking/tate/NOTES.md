# Shirudo Project Tracking

## Check-in: Monday 2026-11-30

### What is new since 2026-11-28

**Commits (2026-11-30, mostly Daniel Borkmann, "proofs" and "skills"):** 16 commits since the last check-in, all dated Nov 29-30, focused on formal-verification skills and proof-harness hygiene:
- `91392d9` skills: require a proof to be shown to fail + name the C the model follows
- `1999081` proofs: add a run that finds assertions no input reaches
- `0b73aaf` docs: name the trusted set loaders among what no proof covers
- `a4b89c7` proofs: drop the allocator the tree manifest proof never calls
- `c0b1de1` proofs: prove policy_path_pattern() on the paths a label may hold
- `dea3b80` proofs: prove name_glob_match() against the wildcard's definition
- `bfc2007` proofs: run the uprobe metadata proof at both record lengths
- `4a0f208` proofs: prove hex_is_lower() in the hex proof
- `005cecb` docs: explain where proof specifications come from
- `b31ee71` docs: group Lean proof coverage by subsystem
- Plus `dbdb125` (Nov 27): CI stale-issue/PR labeler+closer workflow (pinned, dry-run by default).

No release yet beyond the Nov 23 test-kernel build (`test-kernel-45212180772`). Releases remain stale-ish (1 release, a test kernel).

**Snapshot issues (recently updated):** #296 (ML-DSA-87 across detached CMS verification), #422 (docs: quick guides update), #38 (sb_umount walk, 💬6), #250 (upatch list hostile archive entries), #255 (unit coverage util/upatch_table.c + similar.c, 💬1), #290 (make -C testing vm unprivileged Debian 13), #294/#295 (LLM-agent guard bridge / curated shields feed), #233/#235/#238/#239/#240/#241 (packaging, VM bundle, SBOM, completion fixes).
Open PRs in snapshot: #77, #85, #182, #150, #213, #251, #252, #253 — not the same as last check-in's list (no #100/#414/#415 in this snapshot; recheck #414/#415 next time).

### Contribution work in this folder
- `tracking/tate/fixes/unit-tests-similar-upatch-table.patch` (+ `.md`): 11-case unit tests for `util/similar.c` (8 cases) and `util/upatch_table.c` (3 cases). Tested via gcc directly (11/11 pass); `make -C testing unit/...` is blocked on this host (missing tss2 ≥ 4.0, OpenSSL 3.5+, clang -target bpf). Untracked in git until committed; saved as patch.

### Feedback (unchanged in substance)
Strong test harness (per-case child process, strict JSON emitter, sticky errors). Gap remains: coverage in `similar.c`/`upatch_table.c` (drafted) and kernel-specific paths (#38, #290, #233, #238-241) look fragile. Recent activity is in proof harness hygiene — good discipline.

### Watching next
- #296, #422, #38, #250, #255, #290, #294, #295, #233/235/238/239/240/241 — check status changes.
- #150 (docs), #213 (bpffs ancestry + pivot_root), #251, #252, #253 — review-readiness.
- Recheck whether #414/#415/#400/#360/#279 are closed or gone.

## Check-in: Monday 2026-11-30 (round 2)

Fresh pull (3 new commits since last note):
- `a15ce12` testing: status eventlog records on a running target (tpm chain py/sh + test-coverage.rst)
- `c3fd900` docs: require an issue before agents make code changes (AGENTS.md; coordination rules)
- `01707d6` docs: local registry note in example workflow guides (live-patching / runtime-observability / system-hardening)
- `3a0ef59`/`2348386` ci: proofs/Coverity/AFL++/Scorecard on a schedule; scheduled failures open an issue naming changes since the last pass (with main-status.sh changes)

New snapshot shows #415 (init pre-flight at lockdown=confidentiality), #335 (A5/A9/A10 pre-flight), #431 (riscv64 BPF stack 512B), #353 (kernel-obs IPv4-in-IPv6 socket), #303/#302 (java-exec / java-deserial upatches), #433 (target self-enrollment), #101 (signing-key rotation). Previously-noted #38/#296/#250/#290 not shown — unconfirmed closed vs unshown. Open PRs now: #77,#85,#150,#182,#251,#252,#253 (#213,#255,#290,#238-#241 not shown).
