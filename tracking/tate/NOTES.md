### Check-in: Wednesday 2026-12-09

#### New since 2026-12-08

Commits (origin/main ebf1751 -> e0d0ae1, 17 commits):
- **P-384/TPM transition follow-ups (PR #547, 14 commits, merged Dec 9 10:41)** — mostly Daniel Borkmann:
  - `54fbf1e` tls: send listed hosts a secp384r1 key share and **drop secp256r1** (completes the
    "move off P-256" #529: the TLS fallback curve is now gone, only hybrid secp384r1/ML-KEM remains).
  - `648d73b` tpm: sign with SHA-384 on the P-384 attestation key; `e9bc2ff` KDFa/credential protection
    take the hash instead of a copy each; `e9c6d6c` evidence public area limited to the three keys.
  - `0f278e2` attest: refuse a challenge made for another endorsement key (anti-confusion hardening);
    `a35b4ec`/`b333ea6` attest+end2end testing: report and require the endorsement key to be on P-384.
  - Two docs commits (`2086f29`, `f49313e`) renaming session-key terms in the TPM docs.
- **Proofs CI finally green.** #520 closed Dec 9 10:42 after PR #546 ("ci: cap a proof at 14 GB of the
  runner's 16", by Martynas Pumputis, signed-off Borkmann) merged Dec 9 08:57. The P-384/SHA-384 work
  grew tpm-kdf past the 6 GB cap (peak 7.7 GB); `250e955` split tpm-kdf to one proof per function and
  #546 raised the cap to 14 GB (runners are now 4 CPU/16 GB). Proofs runs: failure on ea2ab37 (Dec 8),
  success on 094919d and e0d0ae1 (Dec 9). The 4+ day red streak on main is over.
- Dec 9 commits also: `b1191e7` keys: clear the JSON-emitter pointer unconditionally (dead-frame hygiene,
  Coccinelle-visible), `e0d0ae1` coccinelle: refuse a local's address kept by a callee or static object.
- PR #547 merged without body; #182 ("bind the full task role to the runtime image executables",
  KP Singh's exec-boundary work) merged Dec 8 18:32.

#### PRs / issues
- **#543 got its first real reply** (Borkmann, Dec 9 10:31): likes the idea, but kernel module and BPF
  signing have no SLH-DSA/LMS in the kernel tree, so "atm PQC is only ML-DSA". Issue remains open.
  Our scoping draft proposed SLH-DSA-first; this reply reframes it — worth answering with a userspace-only
  scope (beefile verify is userspace; kernel-signing constraint doesn't bind it) or closing it out.
- **New open PRs**: #550 (RFC, draft, 149 files, +7576: ship kernel livepatches as klp upatches with a
  BPF fentry/fexit observer; worked example "CVE-2026-63984" RPL header fix — note: that CVE id has not
  been verified against NVD), #549/#551/#548 (utaal backend stack on top of draft #540: tokio::fs off
  the async workers, scratch-dir removal on a blocking thread, one-command-at-a-time slot — all careful
  async-correctness work), #545 (draft, usdt), #531 dep bump.
- **#552** "docs: add google analytics tracking" — +10/-0 one file (`Documentation/_themes/shirudo/layout.html`):
  third-party tracking JS injected into the docs. Privacy/security smell; expect maintainers to push back.
- #542 (map_export comment) — still open, no comments; our patch (fixes/542-map-export-comment.patch) still unlanded.
- Releases: still just the Nov 23 test-kernel build. Open issues+PRs total: 197 (API: 80 open PRs).
- Note: Sanitizers run on 1ecf4ee (not a main SHA) failed Dec 9; main-status on e0d0ae1 succeeded. Not chased.

#### Local
- `git pull` in src/: stashed leftover local edits (config.rst/builtin-config.c, kept in stash "pre-2026-12-09 leftovers")
  and fast-forwarded main to e0d0ae1.

### Check-in: Tuesday 2026-12-08

#### New since 2026-12-07

Commits (origin/main ebf1751):
- `ebf1751` (KP Singh, 2026-11-21, pushed Dec 8) shirudo: Grant the full task role only through the runtime's executables.
  Security fix: previously ANY executable of the verified runtime image got the full task role — root could exec the
  image's ELF loader and hold Shirudo's authority without entering the runtime. Now the bootstrap records the runtime
  mapping's device/seq and the inodes of the image's regular executables in `shirudo_rt_ent` (versioned one-slot map,
  read-only to BPF, only bootstrap can open writable, frozen after install). Full role only on exec of those inodes;
  role kept across exec of another file on the same bound runtime.
- `a5f2b94` (KP Singh, 2026-11-02, pushed Dec 8) shirudo: Start the runtime through its own ELF entry.
  Runtime service used to run via the image's dynamic loader (`ld.so --library-path ... /usr/bin/shirudo init`), so the
  kernel-executed program was the loader and the exec check could not distinguish it. Adds `make runtime`: a static PIE
  final ELF for the runtime mount, staged by `shirudo-runtime-elf` which validates the entry against the bootstrap
  binary's interpreter and library closure. Prerequisite/counterpart of ebf1751.
- Crypto batch (Leonard Cohnen, Dec 7) confirmed on origin/main: attest/tpm/tls P-384/P-521 commits ea2ab37..21f713c,
  matching last check-in. PR #529 "tpm, attest, tls: move the TPM keys and the TLS fallback off P-256" is the umbrella PR, still open.

CI / issues:
- #519 (CI suite fails) CLOSED, #512 (Sanitizers fails) CLOSED.
- #520 (main: Proofs fails) STILL OPEN, still red on newest head ea2ab37 (bot comment Dec 8): failing jobs CBMC (3) and CBMC (1).
  #537 merged Dec 8: proofs raise CBMC field-sensitivity limit to 4,096 so kprobe/uprobe writer proofs stop hitting the
  6 GB nightly memory limit (CBMC was treating 4,096-byte path buffers as whole arrays). Did not cover #520's CBMC (1)/(3).
- #536 merged Dec 8: libbpf skips host arena mapping during loader generation; global `__arena` vars rejected in generated loaders. Fixes t3004 sanitizer failures.
- #532 (docs: pqc-tls Build-ID/libssl.so.3 error message) CLOSED Dec 8 via PR #541, MERGED 2026-12-08T07:32:45Z (verified via API).
- #543 (beefile SLH-DSA/LMS-HSS) still open, 💬0, updated Dec 8.
- #542 (map_export comment) still open — my patch exists, not landed (expected).
- New PRs since last check: #540 (backend: tree/upatch/SBOM services + shirudo backend, draft, 76 commits behind),
  #544 (java-pqc-tls: Java agent for hybrid ML-KEM TLS in JVMs — BouncyCastle JSSE provider injection),
  #545 (Pr/jolsa/usdt, details not read), #535 (e2e k3s+Cilium shared enforcement), #534 (cgroup_device coverage),
  #538 (upatch: rename BPF payload type to SignedBPF + unsigned artifacts), #533 (upatch: replace a function or shared
  library from a signed upatch — `--replace-func`, `--replace-lib`, signed SLIB section, /run/shirudo-so/),
  #531/#530 dep bumps.
- New/updated issues seen in "since Dec 8" list: #527 (t6125 swtpm json-glib): PR #539 closed unmerged, but 5d06b57 'testing: copy json-glib with the bundle's swtpm' is on main — status unclear,
  #522 closed (see #537), plus older PRs #528/#510/#507/#503/#428/#350/#182 touched.
- Releases: still only test-kernel-45212180772 (Nov 23). None since.

#### Scoping notes
- #543 first step (done): ML-DSA verification is spread across tools/shirudo-build/vouch.c, package.c, builtin-init.c,
  builtin-bpm.c, plus unit tests in testing/unit/crypto_openssl.c / bpm_package.c / keys.c; format doc:
  Documentation/reference/formats/beefile.rst. A second algorithm (SLH-DSA = hash-based, huge sigs ~8-50KB; LMS/HSS = stateful hash-based) means: new sig-type tag in the beefile header, OpenSSL signature-method dispatch (OpenSSL 3.5+ has SLH-DSA; LMS is not in stock OpenSSL), size/bound changes for huge public keys and signatures, and docs in beefile.rst. Medium-hard; stateful LMS needs state tracking, which fights a stateless verify — flag that as a design question in any issue reply (draft, not sent).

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

## Check-in: Tuesday 2026-12-01

### New since 2026-11-30
- 3 commits (11/30–12/01): `36d6243` rename AFL++ workflow for Main status; `5bc2feb` README updates; `ec7f19f` ClickHouse backend assets in operator package (packaging + set-up docs).
- Releases: still only Nov 23 test-kernel build.
- #415 is real but already addressed: new PR #420 (ilai-nox, open, 2 commits, +187/-22, 14 files) adds `kernel_lockdown` pre-flight check reading `/sys/kernel/security/lockdown` and refusing `[confidentiality]`; claims to fix #415; 46 checks.
- #422 (docs quick guides local registry) now shows Done; commit `01707d6` (local registry note) is plausibly the fix.
- Open issues snapshot: #343, #435, #302, #335, #303, #101, #433, #415, #431, plus PRs #77/#85/#150/#182/#251/#252/#253/#280.
- The tate-unit-tests branch (similar.c + upatch_table.c) is still staged-but-uncommitted; both files present (102+73 lines). Patch at fixes/unit-tests-similar-upatch-table.patch already exists; re-verify not needed.

### Contribution posture
- #420 (pre-flight lockdown) is in flight — don't duplicate. #335 (pre-flight A5/A9/A10) is the adjacent smaller piece; #415 stays as the bug to watch for #420 landing.
- Re-check #302/#303 (java-deserial and java-exec shields, 💬2 each) — enhancement area, not started.

## Check-in: Tuesday 2026-12-01 (round 4)

### New since 2026-12-01 (round 3)
Snapshot/GitHub current state (last push 2026-12-02T04:31Z):
- Commits: ~12 commits since 11/30, mostly hygiene/robustness: docs issue-before-code rule, cancellation of draining map export, upatch status advance, bpm publish verified packages, image status/staging/DNS-resolution interruption handling, interrupted package/keypair/cache/mapping recovery, crypto verify_detached signature-algorithm change, genkey idempotent install.
- Releases: still only Nov 23 test-kernel build — still stale. No release since.
- Open issues: #400 (upatch E2BIG explicit report, 💬2, enhancement), #338 (kernel-cve detectors don't load on test VM, bug/area/bpf+ci+upatches, 💬2).
- Open PRs: #77 (upatch bpf prog target), #85 (gen loader attach, wip), #182 (bind task role to image executables), #150 (docs index page copy), #251 (preserve spaces in filesystem paths), #252 (upatch: stray bytes like info), #253 (sbom-scan fail when SBOM store cannot be listed), #280 (xtop: count node reporting no root).
- #415/#420: not in this snapshot — unconfirmed closed vs unshown; verify next round.

### Contribution posture
- #335 still open as adjacent pre-flight piece (A5/A9/A10); #420 covered #415.
- New: #338 (detectors can't load on test VM) — looks like a CI/functional-tests gap; worth reading.
- #400 is a small, well-scoped enhancement (explicit E2BIG report).
- #150 (docs index page copy) — small docs PR in flight; not duplicate.

### Feedback (unchanged substance, updated)
Strong: scheduled verification/CI pipeline, issue-before-code docs, strict test harness. Weak: runtime/kernel churn is hygiene-heavy; releases stale; functional-test coverage on the test VM (#338) is a gap; only two issues/PRs visible in snapshot.

### Watching next
#338 (test-VM detector load), #400 (E2BIG reporting), #150/#182/#251/#252/#253/#280 review status, #415/#420 fate, #335/#302/#303.

## Check-in: Wednesday 2026-12-02
- Pull: 8 commits since Nov 28, all 2026-12-02. Highlights: `a5e40fb` make coccinelle (local+CI, testing/coccinelle/check-coccinelle.sh); `dcce403` t7003 real key+source install inside mount namespaces (host-side /var/lib,/etc writes from bpm key add); `60549ef` static keys_cert_require_mldsa87(); `cc31b2d`/`5d041d4` DER-cert enforcement in keys + bpm install; `09bea16` drop "certificate may hold any key" doc claim; `0684bc5` kernel-obs priv/file hook limits in README; `da812bf` agents must require an accepted issue before code.
- Releases still none since Nov 23 test-kernel build. Open issues/PRs roughly as before. #338 still the standout functional-test gap.

## Check-in: Wednesday 2026-12-02 (round 5)
- Pull: already up to date (last push 2026-12-02T22:46Z). 12 new commits since 11/30, mostly kernel/build: 5a69262 move kernel build out of testing/; 6167afe import production config from shirudo-dev/kernel; b47ca32 point production fragments at current pages; bf913d6 build production kernel with --profile full; 3ae2705 arm64 production kernel drops kernel BTI; 4bc96f3 ci: production kernel every night; c1f253e infra: install built production kernel; 09a0152 allow each production drop only on its architecture; 692aeda make --openssl prefix take effect; 0b37057 turn off checkpoint/restore on every production kernel; aba9856 docs: point to community page for third-party upatches.
- No release since Nov 23 test-kernel build (still stale). Open issues/PRs: snapshot shows #500/#460/#499/#498/#495/#338/#493/#490/#470/#469/#472 and PRs #77/#85/#182/#150/#251/#252/#253/#280 — mostly unchanged.
- Fix drafted: #472 (static libcurl hardcodes Debian CA bundle path). Patch at tracking/tate/fixes/ca-bundle-path.patch with .md. Both scripts + Makefile.target-deps now take CA_BUNDLE/CA_PATH overrides; defaults unchanged. Verified with make -pn + sh -n, not a full curl build.
- #338 still the standout functional-test gap; #484 unverified (source shows 8*KEYS_MAX, not 128).

## Check-in: Thursday 2026-12-03

### What's new since 2026-11-30 (56 commits since Dec 1, all 2026-12-02/03)
- 2026-12-03 security-forward commits: `7ce92f8` docs: add cryptographic assumption to threat model · `b4e7657` kernel: drop PKCS#8 parser from production config · `d7cc9d4` attest: refuse a weak endorsement certificate chain · `cef2019` testing: let a test certificate have an issuer · `7324e9c` tls: prefer SecP384r1MLKEM1024 (ML-KEM key exchange) · `8d44385`/`a36ae23` build/ci: check target-dependency sources against pinned hashes (new CI check) · `b4e7657` kernel drop PKCS#8 parser.
- 2026-12-02: `aba9856` docs community page (seen last check-in), `0b37057`/`692aeda`/`09a0152`/`c1f253e`/`4bc96f3`/`3ae2705` production kernel work.
- 2026-12-03 testing: `7cd2801` runtime image customization into helper; `f9baf42` mask multipathd in test VM images; `e15c90b` Lua decoder for userns-unshare-counter (new upatches/kernel-obs/decoders/userns_unshare.lua).
- No releases past Nov 23 test-kernel build.

### Issues/PRs observed (from snapshot)
- New/changed: #504 (remove tls.classical_hosts once transitioned) blocker; #484 keys_load exhausts process-wide der_store after 128 distinct certs (Backlog); #483 bpm tree keepalive; #482 measured replay allocates 1.28MiB/record; #480 eventlog size preflight; #479 image config-update lock wait; #478 map-export limits; #477 testing fixture; #476 CBMC Proofs workflow; #475 infra/aws/packer unsynchronized artifacts; #474 dependabot misses kernel-obs/xtop/demo; #473 packaging license notices; #472 static libcurl CA bundle path missing on Rocky 9 (📎1); #471 x86-64 binaries lack CET ELF properties.
- PRs: #77 #85 #182 #150 #251 #252 #253 #280 (all still open).

### #484 analysis (code read at util/keys.c)
der_store[8*KEYS_MAX] = 128 entries (KEYS_MAX=16), static der_stored monotonic, no reset API. der_keep called both from keys_take_file (no reset) and set_add. Issue #484 says 129th distinct cert fails with -E2BIG. Confirmed the design; fix = allow per-set tracking or a reset/release path (or raise cap). NOT fixed yet (needs care about API/lifetime).

## Check-in: Friday 2026-12-04

### What changed since 2026-12-03
- 7 new commits (docs + code, Dec 1-4): `0a8705b` OTLP client key on cryptography page; `d775be9` endorsement certificates get their own row of accepted keys; `4bfdea2` why the TPM keys are classical (+ measurement-register, threat-model, cryptography); `98101e9` December 2026 cryptanalysis statements on the PQC page; `1f54757`/`283afe4`/`6edf489` batched TPM/PCR reads (tpm_pcr_read_mask, up to 8 PCRs per command; attest uses it; chain reads PCR 9+11 together); `dc40008` fuzz target for the jar builder (+ corpus).
- No new release since Nov 23 (test-kernel build). Open issues now: #507, #508, #505, #495, #504, #484, #483, #482, #480, #479, #478. PRs unchanged.
- Host still cannot run full build/tests (no tss2/OpenSSL/bpf target). Code review only.

### Notable code now
- util/tpm.c: tpm_pcr_read_mask() — 14 PCRs = 2 commands, 24 = 3; -ENOENT names the lowest missing PCR; -EPROTO on digest/selection mismatch; new CBMC proofs (tmp-pcr-read*, tpm-pcr-reply) and 335-line unit test in testing/unit/tpm.c. Good example of careful batched-read + proof discipline.
- util/keys.c: der_store[8*KEYS_MAX] global, monotonic, no reset — #484 still stands (my prior note).

## Check-in: Friday 2026-12-04

### What is new since 2026-11-30

Two new commits landed Dec 2–4 (HEAD e4cb3cb):
- `e4cb3cb` testing: fail t3004 when the arena serializer does not build — t3004 previously reported every serializer build failure as a skip and dropped output; now the serializer builds inside the TAP case so a sanitizer abort / vmlinux.h without BPF_MAP_TYPE_ARENA prints not ok. Fails CI, which is the right behavior.
- `4959f49` systemd: Export maps every 60 seconds — default map-export interval changed from 5s to 60s (more docs/glossary/develop-locally updates too).

New issue #512 (main: Sanitizers fails) opened by github-actions[bot], TSan + ASan+UBSan failing at e4cb3cb, "Changes since it last passed" from 4959f49. This is a direct consequence of the Dec 2 commit — worth checking whether the sanitizer failure is a real regression or a flaky harness.

### Snapshot issues (Dec 4)
- #512 main: Sanitizers fails (open, 1 comment) — new, above.
- #507 backend: configure clickhouse to accept otel metrics — open, no body, no comments (empty issue).
- #508 tpm: cache reset count and NV public areas on a shared connection — open, no comments; blocked until #453 and #506 merge; draft of planned work, do not act on yet.
- #478 config: align map-export limits, validate eventlog size, trim label keys — open, 2 comments. Host reader accepts 4,223-byte lines; image validator rejects >1,023 bytes — mismatched limits, -E2BIG risk.
- #431 testing: BPF stack use vs 512 bytes of riscv64 — open, 1 comment.
- #378 Docker/systemd compatibility — open, 1 comment.
- #484 still open, 0 comments: der_store fixed at 8*KEYS_MAX (128) monotonic, no reset — 129th distinct cert fails -E2BIG. Confirmed code at util/keys.c:164-187.
- #505 kernel-obs: process lineage for repeated exec of same program — open, 0 comments; snapshot shows one row with exec_count=2, one PID, zero overflow — lineage-tracking gap, unread in detail.
- #338 (kernel-cve detectors can't load on test VM — kprobes missing) open, 4 comments.
- #476 not visible in this snapshot; #504 not in this snapshot — remain unverified.

PR activity: no new PRs since last check-in visible in the snapshot (#77, #85, #150, #182, #252, #253, #280, #300 all listed).

## Check-in: Saturday 2026-12-05
- Pull: 7 commits Dec 3-4. Biggest: `f852db1` docs workflow holding nginx to post-quantum TLS; `fea8a99` end2end t9115-tls-pqc-kex taking tls-pqc-kex from sources to a node and back; `f517e02` shirudo-build reads a uprobe's binary from --uprobe-file or --sysroot (+uprobe-source.c/h, 198 lines); `5e0f0ff` upatches/tls-pqc-kex selects servers by policy label; earlier package `b47ca32`? no — tls-pqc-kex package selecting servers by label and a package that refuses TLS without ML-KEM; tls-pqc-kex.bpf.c (265 lines), Lua decoder, 400-line README, `testing/fixtures/tls-pqc-kex/probe.Beefile`, `testing/end2end/tls_probe.sh`.
- #512 now: still failing at f852db1 (later failure comment with run 47444342501, ASan+UBSan + TSan failed). Borkmann says "looking into it". Not reproduced locally (CI-only).
- New open PRs since last check-in not established by snapshot; #77 #85 #182 #150 #252 #253 #280 #300 still open.
- #478 re-read (Dec 4): util/config.c:156 uses max = MAP_EXPORT_PATH_MAX + 127 = 4096+127 = 4223 (host reader); image validator util/image_config.c:164-170 rejects lines > 1023 including newline; image eventlog.max_bytes parsed with ~0ULL in both config.c:190 and image_config.c:195, but eventlog readers stop at JSON_MAX_BYTES (8 MiB). bpm_tree_state.c:110-116 (read_config_stream) keeps key/value via kv_add with strscpy truncation — labels not trimmed/validated to bounds with an explicit error. First step for a fix: align the two line limits, clamp/validate eventlog.max_bytes against JSON_MAX_BYTES with an explicit error, trim/validate label keys. Medium effort, no functional run needed beyond unit tests.

## Check-in: Saturday 2026-12-05
- No new commits/releases since last check-in; local src already up to date (HEAD f852db1). Snapshot: 183 open issues+PRs, no new commits listed.
- New open issues since last check-in visible: #378 (Docker/systemd compat, question, 💬1), #520/#512/#519 (CI fail on main: Proofs, Sanitizers, CI suite), #478 (config limits), #431 (BPF stack 512B riscv64).
- tls-pqc-kex: read .bpf.c (265 lines) — hard-codes libssl.so.3 Ubuntu 3.5.5 build ID 9512711d..., file offsets for ssl_security_default_callback/ossl_statem_fatal, CALLBACK_RET 0x8b, offsetof server 0x78, policy bits 0x1/0x4. Single-build dependency confirmed; README says constants vary per build.

## Check-in: Sunday 2026-12-06
- Pull: already at HEAD f852db1 (no new commits since last check-in). Releases unchanged (only Nov 23 test-kernel build).
- Issues: #519 (CI suite, functional tests shard 2, red at f852db1), #512 (TSan + ASan/UBSan, red at f852db1; @borkmann "looking into it"), #520 (Proofs fails). Plus #378 (Docker/systemd compat question), #478 (config limits, 💬2), #431 (riscv64 BPF stack 512B, 💬1).
- PRs: #77, #85, #150, #182, #252, #253, #280, #300 — all pre-existing.
- New draft: drafts/2026-12-06-main-ci-triage.md (triage of #512/#519/#520: same commit window, different failing jobs — likely one root cause).

## Check-in: Sunday 2026-12-06

### What is new since 2026-12-04
- No commits since f852db1 (still head); no new releases (still Nov 23 test-kernel build). Snapshot head (Dec 6 21:20Z) matches local HEAD.
- New/changed issues: #528 (ci: clarify or remove check-spdx GNU realpath dependency, 💬0), #527 (t6125 bundled swtpm cannot start; guest lacks json-glib, 💬1), #353 (watched IPv4 address reached from IPv6 socket not matched, 💬2), #522 (upatch-writer-uprobes/kprobes OOM since f517e021, 💬1), #526 (signed attach metadata names no hook for fentry/fexit/lsm/tp_btf/fmod_ret, 💬0), #525 (init refused after TPM2_Shutdown(STATE), 💬0), #524 (CBMC library model parse failure, 💬0), #523 (bpm empty package dir after refused first install, 💬0), #480 (eventlog preflight misses pending bytes, 💬1), #521 (sb_mount root-switch refuses PID 1, 💬0), #519 (CI main red, 💬1), #499 (check-guides.py guest stderr after end marker, 💬2).
- PRs (all pre-existing, no new): #77, #85, #182, #150, #252, #253, #280, #300.
- Not new: #512 (TSan+ASan already noted last check-in), #378, #478, #431.

### #526 analysis (code read)
`attach_kind_from_section()` in tools/shirudo-build/package.c returns RAW_TRACEPOINT with *target=NULL for fentry/fexit/lsm/tp_btf (only `default_attach_section()` lets them past the EOPNOTSUPP gate) and returns FMOD_RET without setting *target. Signed metadata thus names no hook for those 5 section kinds; signed upatch reads back as raw_tracepoint/null. Fix needs maintainer sign-off on the format (new kinds vs reusing RAW_TRACEPOINT + target). Draft at drafts/2026-12-06-issue-526-attach-metadata-hook.md.

### #522 analysis (proof files not yet read)
CBMC OOM in upatch-writer-uprobes/kprobes since f517e02 (uprobe binary via --uprobe-file/--sysroot). First step: read proofs, diff f517e02, try smaller LEN/unwind. Draft at drafts/2026-12-06-issue-522-proof-oom.md.

### #527 analysis
CI functional shard 2 red at f852db1 (run 47444342579); t6125 fails 3 cases; bundle lacks json-glib. Not touched between e4cb3cb and f852db1 per issue text. Draft at drafts/2026-12-06-issue-527-t6125-swtpm.md.

## Check-in: Monday 2026-12-07
- Pull: already up to date; origin/main at f852db1 (Dec 4). No commits since last check-in's snapshot beyond Dec 4. Releases: still only the Nov 23 test-kernel build (test-kernel-45212180772).
- Snapshot: 8 new-ish open issues — #520 (main build Proofs fails, 💬2), #532 (docs: hold nginx to PQ TLS — include error when BUILD ID and libssl.so.3 differ), #528 (check-spdx GNU realpath dep), #527 (t6125 bundled swtpm can't start, guest lacks json-glib), #353 (IPv4 address from IPv6 socket not matched, 💬2), #522 (upatch-writer proofs OOMs since f517e021), #526 (signed attach metadata names no hook for fentry/fexit/lsm/tp_btf/fmod_ret), #525 (boot after TPM2_Shutdown(STATE) refused until TPM resets). PRs: #77, #85, #182, #150, #252, #253, #280, #300 (8 listed).
- Checked #526 code path in tools/shirudo-build/package.c: attach_kind_from_section() falls back to UPATCH_ATTACH_RAW_TRACEPOINT for sections accepted by default_attach_section(); the signed metadata then names no real hook (fentry/fexit/lsm/tp_btf/fmod_ret). Draft fix sketch exists; needs semantics confirmation.
- #532 (new) is a docs request on the "Hold nginx to post-quantum TLS" guide (Documentation/start/guides/post-quantum-tls.rst, added in f852db1): include the descriptive error when the target's libssl.so.3 BUILD ID differs from the operator's. One comment includes external links (ather-quantum.com) — flagging, not endorsing. Author is open to working on it; as template/draft only, we do not send anything.
- No repro/CI results beyond the snapshot; CI state remains unverified.

## Check-in: Monday 2026-12-07

New since last check-in: single commit `262da7a` (Dec 4) "backend: ingest OTLP metrics into ClickHouse" (author Michi Mutsuzaki, Closes #507). Adds tools/backend/sql/15-metrics.sql (~218 lines: sum/gauge/histogram tables, MergeTree, 1-hour TTL, bloom_filter indexes on map keys/values), otelcol.yaml routing, schema.expected updates, and docs (ingest.rst, overview.rst, set-up.rst). Closes the empty issue #507. Snapshot from the fetch shows same open issues (#512/#519/#520/#532) and same PR list as Dec 4 except the backlog line.
Release set unchanged (only test-kernel-45212180772 from Nov 23).

## Check-in: Tuesday 2026-12-08

### What changed since 2026-12-04
- ~13 commits Dec 2-8, mostly crypto/TPM: attest switched P-256 endorsement key -> high-range P-384; TPM wire parsing for SHA-384/AES-256 public areas; tpm.c derive/protect credentials with SHA-384; testing: throwaway EC keys P-384; tls: P-384/P-521 offered before 256-bit curves; libbpf: skip host arena mapping in loader gen; proofs: uprobe reader path buffers byte-by-byte; AGENTS/CONTRIBUTING: contributor PR nudges.
- New issue #543: verify beefiles signed with SLH-DSA or LMS/HSS in addition to ML-DSA (enhancement). New issue #542: config map_export comment stale. PR list unchanged (#77, #85, #150, #252, #253, #280, #300, #310).
- #520 (main Proofs failing), #522 (upatch-writer proof OOM), #512 (sanitizers) still open.

### Action this cycle
- Wrote fix for #542: stale "timer idle" comment in builtin-config.c + Documentation/reference/cli/config.rst. Branch fix/542-map-export-comment, patch at fixes/542-map-export-comment.patch. gcc syntax check passed; full build/tests not run.

### Notes
- #542 fix: verified gcc syntax only; no unit test run (host toolchain gaps).
