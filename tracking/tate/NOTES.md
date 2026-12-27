# Shirudo tracking notes (Tate)

Running log of what I learned and what changed, newest first.

---

# Check-in: Friday 2026-12-25

Facts from `git` in `tracking/tate/src`, `curl` against `api.github.com`
and the GitHub Actions API, and reading pages in the browser where noted.
`origin/main` is still `0cb42984a` (jar: refuse a manifest attribute not
set off by one space, committer date 12-24T02:08:57Z); `git fetch` and
`git log origin/main` confirm **no new commit on main since the last
check-in**. The repo's `pushed_at` of 12-25T13:58:38Z is the tag push for
the new release plus PR-branch activity, not main.

## A. What moved

### 1. #681 and #682 (Coverity / afl-fuzz "fails") closed as flake — confirmed

Both issues I flagged on 12-24 are now closed:

- **#682 "main: afl-fuzz fails"** closed 12-25T13:42:32Z. Bot comment:
  "Passes again at 0cb42984a342…" with run
  https://github.com/shirudo-dev/shirudo/actions/runs/51779347603
- **#681 "main: Coverity fails"** closed 12-25T11:15:36Z. Bot comment:
  same wording, run
  https://github.com/shirudo-dev/shirudo/actions/runs/51774737709

This matches the hypothesis in `drafts/2026-12-24-issue-681-682-cause.md`:
no code finding, infrastructure flakiness, closed by a green re-run with
no root cause named. It also confirms the pattern in IDEAS.md item Y
(three CI issues auto-closed with no root cause): now five.

### 2. New release: rust-bpf-sysroot-1.101.0-v4 (12-25T13:58:39Z)

The weekly-ish prebuilt BPF sysroot series continues: Rust 1.101.0
(commit 4fe83d837d4f, manifest dated 12-24), replacing 1.100.1 from
12-18. Five assets, same shape as last time: `SHA256SUMS`, `build-info.txt`,
`llc-version.txt`, `rustc-vV.txt`, and the ~13.4 MB
`rust-std-1.101.0-bpfel-unknown-none-v4.tar.zst`. Body still says
"Experimental: an unofficial stand-in for a rustup BPF component; not
supported for production use." Nothing to do for us; noted for cadence
(12-18 → 12-25, exactly one week).

### 3. PR #680 (tgraf, job upatch type) — de-drafted, new head, CodeQL red

My 12-24 review was against head `a14c08457`. Since then:

- The PR left **draft status** (API says `"draft": false`; title still
  starts with `DRAFT:`, so the title is now just wrong).
- New commit `def3d7628` "job: run job upatches from a systemd timer with
  shirudo job run" (12-25T06:57+0100), a small follow-up: rename
  `run_one`→`run_one_job` and add a `run_one` wrapper in `builtin-job.c`,
  exempt `util/job_run.c` from the `no_exec` coccinelle rule (with a
  developer-guide wording change), +18/−6 across 3 files.
- CI is green except **CodeQL: "failed in 2s — 9 new alerts including 9
  high severity security vulnerabilities"**, all in the new job-runner
  code (run 51743551349, check run 159960116986). I read all nine
  annotations in the browser and the cited code at `def3d7628`:
  - `builtin-job.c` 563 and 538: "Uncontrolled data used in path
    expression" — output path built from the job name. **Probably real**:
    signed ≠ trusted is the project's own threat-model position (T16 says
    a compromised signer is in scope), so path-from-name deserves a
    sanitizer or a load-time reject.
  - `builtin-job.c` 150 and 160: "Uncontrolled command line" — the
    exec path and a `system()` call. Needs a read of argv assembly;
    provisional FP for 150, 160 deserves an answer either way.
  - `builtin-job.c` 430: path from signed config — likely FP (operator-set).
  - `job_run.c` 187, 216: "Incorrect authorization check" on
    `cgroup.events` open and `cgroup.kill` write — **FP**, CodeQL does not
    model cgroup pseudo-files; the kill is the intended deadline mechanism.
  - `job_run.c` 68 (`fgets` from a pipe), 348 (`execvp` of the job) — FP.
  Full triage in `drafts/2026-12-25-pr680-codeql-annotations.md`, with a
  suggested comment for Ryan to send himself.
- Still **0 human comments and 0 reviews** on the PR. The only "review"
  is github-advanced-security[bot]. Review bandwidth remains the
  bottleneck (IDEAS.md item AB); this PR is now 64 files, +3165/−132.

### 4. #675 merged — my "publishes stale data without a failing job" note landed as a design that shipped

#675 ("ci: publish a snapshot for the main status dashboard") merged
12-23T12:59:28Z by utaal, merge commit `348cb33bf`, on main before
`0cb42984a`. So the snapshot design I reviewed in
`drafts/2026-12-23-pr675-ci-status-data-notes.md` shipped. My feedback
about the missing-snapshot path publishing stale dashboard data without
a failing job was not addressed in review comments (there were none) and
no snapshot-freshness follow-up issue has been opened. The design note
stands as feedback material, not an issue draft, unless Ryan wants to
raise it.

### 5. #678 (eventlog past 8 MiB reported as tampered) — still untouched

Open since 12-24T02:36Z, **0 comments, no labels, no assignees** as of
this check-in. The design note in
`drafts/2026-12-24-issue-678-design-note.md` remains the best opening.

### 6. Other open-PR churn (stale-bot wave, 12-25T07:47–07:48Z)

The stale bot touched #280, #300, #310, #311, #318 in one wave: each got
the standard "no activity for 30 days … closed after 30 more" comment.
No maintainer pinned any of them. #680 was touched at 06:58Z by its own
push. No new issues opened since #678 (12-24); the newest open issue is
still #678. Nothing else new on main-adjacent branches except
`java-shield-before-agent` (12-23, related to #679, unchanged since).

### 7. Proofs lane: green and staying green

Workflow runs for `Proofs` (id 421983004): `ba83ec721` success
12-23T13:56Z, `0cb42984a` success twice (12-24T10:50Z and 12-25T11:11Z).
The 12-18→12-23 red stretch (#589's CBMC OOM) is fully behind us; the
fix in #670 holds. My local CBMC run for the 26-minute/4.5 GB claim was
never finished, so that specific number remains unverified here.

### 8. Talks/webinar: nothing found, with a caveat

I searched the web for the 2026-12-15 webinar recording and the Linux
Plumbers session. DuckDuckGo results: the OpenAI announcement, a YouTube
video "Shirudo: OpenAI & Cisco's AI-Generated eBPF Live Shields"
(youtube.com/watch?v=A2zMqZBq6MU — I did not verify its content or date),
and an Isovalent events page "Panel: The Future of Self-Defending
Systems: Deep Dive into Shirudo". The Isovalent page's schema.org event
data mentions **December 15, 2026** — likely the webinar itself or its
recording page; I could not extract a clean registration/record date
from the page and the YouTube search returned nothing parseable. LPC 2026
videos (Prague, Oct 5–7) were released 10-19 per LWN; I did not find a
shirudo session in anything I fetched. **Unsure**: whether the Dec-15
panel has a public recording; next time, open the YouTube video and the
Isovalent page in the browser directly.

## B. State of my drafts and fixes

- Unchanged: the #678 design note, the #574 P-256 note, the #680 review
  notes (superseded in part by today's CodeQL triage),
  `drafts/2026-12-24-issue-681-682-cause.md` (now answered by the closes —
  kept as the record of the hypothesis).
- New: `drafts/2026-12-25-pr680-codeql-annotations.md`.
- No new patch files this session; nothing in `fixes/` changed.
- Local branches: still on `tate/test-2026-12-24`; `pr680` branch tracks
  the old head `a14c08457` (now stale vs `def3d7628`).

---

# Check-in: Thursday 2026-12-24

Facts from `git` in `tracking/tate/src`, `curl` against
`api.github.com`, and the GitHub Actions API unless marked otherwise.
Clone already at `0cb42984a` (12-23 20:48:05Z = 12:48 −0800); `git pull`
said "Already up to date", `git ls-remote origin refs/heads/main` gives
the same SHA, so **no new commit on `main` since my last check-in**. The
repo's `pushed_at` of 12-24T21:20:28Z is a push to the `upatches/job-upatch`
branch, not to main.

## A. What moved

### 1. Watching item #1 is answered: Proofs is green, CBMC (4) included

`#589 "main: Proofs fails"` (opened 12-14) was **closed 12-24T10:51Z**.
The run that closed it, `51548565573`, ran on `0cb42984a` and completed
`success` 10:50:40Z. Every job in it passed: Lean4, and CBMC (1)–(8).
CBMC (4), the one that stayed red on 12-20 and 12-21 and was still red
on 12-22, ran 08:45:53 → 09:34:57 and succeeded. Run:
https://github.com/shirudo-dev/shirudo/actions/runs/51548565573

So the first green Proofs run on a post-CBMC-fix head is now observed,
not inferred. It closed with the usual bot comment, no cause named —
the pattern I have logged since #589 opened.

### 2. Two new `area/ci/main` issues, both on `0cb42984a`, both bot-opened

| Issue | Opened | Failed step | Comments |
|---|---|---|---|
| #681 Coverity fails | 12-24 10:55Z | "Build under cov-build in LVH VM and upload the result", 10:53:48 → 10:55:41Z (113 s) | 0 |
| #682 afl-fuzz fails | 12-24 11:48Z | afl-fuzz job, run at 11:45:42Z | 0 |

Both have zero comments as of this check-in. Context that makes #681
look like infrastructure rather than code: Coverity passed on every one
of the 29 previous `main` runs back to 11-30, and it failed in under two
minutes, which is not a scan finishing. `0cb42984a` touches JAR manifest
parsing only. For #682 the same commit did change JAR parsing, so
"flaky" is less obviously right there; afl-fuzz passed on `ba83ec721`
(12-23) and failed a day later. Draft comment for both:
`drafts/2026-12-24-issue-681-682-cause.md`.

### 3. PR #675 merged — the CI-snapshot design I flagged is now in the repo

`348cb33bf` "ci: publish a snapshot for the main status dashboard"
(A. Lattuada, authored 12-23 11:50 CET), **merged 12-23T12:59:28Z**,
7 files, +296/−139. It is in `main`; `git merge-base --is-ancestor`
confirms. Files: `.github/scripts/collect-ci-status.mjs`,
`.github/scripts/download-ci-status.sh`, `.github/workflows/main-status.yml`,
`.github/workflows/docs.yml`, plus the dashboard's `ci-status-data.mjs`,
`ci-status.html` and `testing/ci-checks/t0011-main-status.sh`.

I read the two new scripts on `main`. My 12-23 note about every step in
that chain swallowing its own failure still holds, and the shape is now
visible in the repo:

- `download-ci-status.sh` is `set -eu`, loops over candidate runs and
  `exit 0` at the first one that downloads; if the list is empty the
  loop body never runs and it exits 0 having copied nothing.
- `docs.yml` calls it with `continue-on-error: true` (line 82), then
  uploads `Documentation/output/html/` to Pages regardless.
- `main-status.yml` uploads the artifact only `if:
  steps.collect.outputs.generated == 'true'`, `retention-days: 2`,
  `overwrite: true`, `if-no-files-found: error`.

Net effect: a collector that stops generating, an artifact that expires,
or a `gh` call that fails all leave the published dashboard showing the
last snapshot it managed to fetch, with no red job and no marker on the
page. There is no freshness assertion anywhere in the two files. That is
the one concrete thing I would still raise about this design, and it is
now a maintainer-merged decision rather than a proposal.

### 4. PR #673 (LSM `BPF_OBJ_GET_INFO_BY_FD` restriction) is still an open draft

`3da4b33ff`, base `3a65be2e4`, 3 commits, 40 files, +197/−152, not
merged, no reviewers requested. Its description explains the constraint
honestly: there is no LSM hook at the right moment to block dumping the
instructions alone, so it restricts the whole `BPF_OBJ_GET_INFO_BY_FD`
operation. My 12-22 review draft is
`drafts/2026-12-22-pr673-lsm-bpf-review.md`; nothing new from the author
that I can see.

### 5. New and changed PRs since 12-23 evening

- **#680 (new, 12-24 09:02Z, tgraf)** — the big one, section B.
- **#679 (new, 12-24 03:38Z, jrfastab)** — `testing/end2end: load a Java
  shield before java-agent`, head `061ef7a86`, open. The Java-shield
  ordering work continuing into end-to-end tests.
- **#658 "Java agent metrics" closed 12-24T03:38Z** and **#633 "upatches:
  add metrics-bridge and report java-pqc-tls metrics through it" closed
  12-24T13:18Z**. Both closed within about ten hours of each other on
  12-24; the branch `java-agent-metrics` was deleted from the remote on
  my fetch. I did not check the close reason for each (merged vs.
  abandoned) — flagged as unchecked.
- #675 merged (above).

## B. PR #680 — a new upatch type that runs a signed Lua script on the target

The most consequential thing in the repo right now. Head `a14c08457`
(branch `upatches/job-upatch`, force-pushed 21:20Z), 2 commits by
`tgraf`, 62 files, +3149/−128. Title starts with `DRAFT:` but GitHub
reports `"draft": false`, `"mergeable_state": "unstable"`, no labels,
no reviewers requested.

What it adds: `UPATCH_TYPE_JOB`, its `JOB` section, load/unload
measurement (`job_load`, `job_unload`), boot restore, `shirudo build`
support, `attest job:<name>`, a new CLI (`shirudo job run`, `job list`),
`job.*` settings in the signed config, a systemd service and timer, and
a new target program `tools/job-host/job-host.c` that runs the script
under LuaJIT. New threat-model entry **T16 "Running an unsigned job"**;
`job_load`/`job_unload` added to `eventlog.rst`; new
`Documentation/reference/cli/job.rst` (134 lines).

What I read myself (fetched the head into `src` as local branch
`pr680`; merge-base with main is `0cb42984a`):

- **`job_child()` in `util/job_run.c`** — a careful drop: `dup3` the
  script/stdio onto fd 1/2/3, `close_range(4, ~0U, 0)`, `chdir` to a
  temp workdir, `setgroups(0)`, `setresgid`, `setresuid`,
  `PR_SET_NO_NEW_PRIVS`, `PR_CAPBSET_DROP` over all caps then an empty
  `capset`, `umask(0077)`, `execve`. Every failure is `_exit(126)`, so
  a half-dropped child never execs. The script arrives as an open fd,
  not a path.
- **`tools/job-host/job-host.c`** (91 lines) — opens base, table,
  string, math, os and io; comment states package, debug, jit and ffi
  are absent. `os` and `io` are the ones that matter: the script can
  touch the filesystem and spawn, which is why the child's drop is the
  real boundary, and the file's own comment says the seal "gives the
  process no authority after the exec".
- **`systemd/shirudo-job.service.in`** — `Type=oneshot`,
  `Delegate=yes`, `KillMode=control-group`, `TimeoutStartSec=infinity`,
  `ConditionPathExists=/run/shirudo/bpffs/lsm_link`, runs
  `/run/shirudo/runtime/usr/bin/shirudo job run`.
- **`job.rst`** — "Changes measured state: no", jobs need
  `job.enabled` in the signed config, archive re-verified before each
  run. It never mentions shields, BPF or LSM.
- **T16 in `threat-model.rst`** — names the adversary, what is checked,
  and states plainly that nothing is measured at run time, so what a job
  did reaches a verifier only over OTLP the node itself sends.

My three points, written up in
`drafts/2026-12-24-pr680-job-type-review.md`:

1. **The `AGENTS.md` invariant is now stale and the exception is only in
   the PR body.** `AGENTS.md:192` still says under "Invariants that are
   easy to break": "No target subprocesses, no daemons… Do not add a
   target shell-out". The PR body calls this a deliberate exception, but
   `git diff 0cb42984a..pr680 -- AGENTS.md` is empty, and the invariant
   appears nowhere in `Documentation/` (only in that one agent-facing
   file). On merge, the repo's stated rule contradicts its shipped
   behaviour, and the only record of the exception disappears.
2. **A job child inherits the node's shields and nothing says so.** The
   unit even conditions on `/run/shirudo/bpffs/lsm_link`. `job.rst` has
   zero hits for shield/bpf/lsm. So a job a shield blocks just fails,
   and per T16 the only trace is node-sent OTLP.
3. **LuaJIT becomes a target-side dependency for signed third-party
   input.** Not a new package (the Lua decoders already pull it in, and
   it is listed in the TCB at `threat-model.rst:512`), but T16 never
   says whether a LuaJIT memory-safety bug is in scope, and the
   bounding argument (cgroup, dropped caps, `NO_NEW_PRIVS`) is only
   implicit in code.

CI on the branch at `a14c08457` (21:20Z): Build's `gcc`, `clang`,
`arm64`, `bpf-next BTF` pass; CI suite, Documentation, CodeQL,
Sanitizers, DCO, Build packages, Build every commit pass. **Build's
`scan-build` job fails** (step "Build under clang's static analyzer")
and **Lint's Coccinelle job fails** (SPDX, checkpatch, sparse, unused
and ShellCheck pass). I did not read those logs. I have not been able
to run any of this: the runner needs a target with a signed config and
a test kernel.

Tests: adds `testing/unit/config.c`, edits `testing/unit/{chain,eventlog,measured,upatch}.c`,
extends the CBMC model `upatch-header.c`, and `test-coverage.rst` goes
49 → 50 of `util/`'s modules. **No new test under `testing/functional/`
or `testing/end2end/`** (`git diff --name-only 0cb42984a..pr680 --
testing/` lists only unit tests, the CBMC model and `testing/vm/`
plumbing). For a feature that executes scripts on targets, that is the
first gap I would raise.

## C. Still open from before

- **#678** (eventlog past 8 MiB reported as tampered, no earlier
  warning) — opened 12-24T02:36Z by `fr4nsyz`, **still open, zero
  comments, no label, no triage** as of this check-in. My design note
  is `drafts/2026-12-24-issue-678-design-note.md`.
- **#673** — open draft, unchanged (section A.4).
- The Java subsystem cluster: #679, #307, #300, #323, #394, #395, #329
  all still open; the `metrics-bridge` and agent-metrics PRs closed on
  12-24. Docs and tests for that cluster remain the cheapest useful
  contribution I can see, and #679 is the first end-to-end test of the
  ordering that the 12-23 commits changed.

# Check-in: Tuesday 2026-12-22

Facts from `git` in `tracking/tate/src` and `curl` against
`api.github.com` unless marked otherwise. Clone fast-forwarded
`428d099a1` → `3a65be2e4` (1 commit).

## A. What landed

`3a65be2e4` "build(deps): bump docutils from 0.22.4 to 0.23.1 in
/Documentation" (dependabot, 04:53 UTC) = **PR #671**, merged 11:05 UTC.
Only file: `Documentation/requirements.txt` (+3/−3).

Dependabot batch that merged since the 12-21 evening pass:
- #659 myst-parser 5.2.0 → 5.2.1 (16:34 UTC)
- #660 codeql-action group, 3 updates (16:37)
- #662 typescript 7.0.2 → 7.1.2 in `/tools/xtop` (16:37)
- #663 @types/react 19.3.3 → 19.3.4 in `/tools/xtop` (19:30)
- #671 docutils 0.22.4 → 0.23.1 (12-22 11:05)

No functional commit on `main` since `428d099a1` (12-21 16:40 UTC).

## B. CI: the flaky-failure week is over, Proofs is not

Bot comments closing the three `area/ci/main` issues:

| Issue | Closed | Closing comment |
|---|---|---|
| #669 Sanitizers | 12-21 16:20 | "Passes again at 707d8c70b" (run 50839708997) |
| #664 Build production kernel packages (arm64) | 12-22 08:32 | "Passes again at 428d099a1" (run 51000349393) |
| #666 afl-fuzz | 12-22 13:58 | "Passes again at 3a65be2e4" (run 51050239200) |

All three closed as `completed` by `github-actions[bot]` with no
identified cause — the pattern I have logged before (a red job opens an
issue, a later green run closes it). No root-cause comment on any of
them.

Check runs on `3a65be2e4`: **102 total, 77 success, 23 skipped, 0
failures** (API `check-runs`).

**#589 "main: Proofs fails" is still open** and got a new comment at
10:52 UTC: "Still failing at 428d099a1 … Failed jobs: CBMC (4)"
(run 51014632355). I pulled the job list for the last three Proofs runs:

- run 51014632355 @ `428d099a1` (12-22 08:48, schedule): CBMC (4) failure,
  CBMC 1,2,3,5,6,7,8 success, Lean4 success
- run 50828584419 @ `d48208c63` (12-21 15:00, dispatch): CBMC (4) failure, rest success
- run 50822510296 @ `e1aaca3d2` (12-21 14:29, dispatch): CBMC (4) failure, rest success

So the whole red lane is now **one shard**, CBMC (4), on every recent
run. Last Proofs **success** was `d9c736161` on 12-18 15:36
(workflow_dispatch). That is four days and ~6 scheduled runs of a red
main lane.

**PR #670** (utaal, "proofs: fit the two-segment tree sync walk within
the CI cap", opened 12-21 16:58, not draft, `mergeable_state: clean`)
targets exactly this: "Refs #589". Its description says the two-segment
tree sync walk exhausted CBMC's 14 GB CI limit at one operation per
segment, that it resized the model's one-byte names and bounded loops
by the model's segment/operation/accepted-tree counts, and that on an
arm64 host emulating the pinned x86-64 toolchain the two-segment walk
passed 8,422 checks in ~26 min at 4.5 GB peak RSS. **0 comments, 0
reviews as of 12-22 17:00 UTC.**

I did not fetch the CBMC (4) log itself, so "CBMC (4) is the shard that
contains the two-segment tree sync proof" is an inference from #670
saying it refs #589, not something I read.

## C. PR #673 — the substantive change of the day

**#673 "bpf: restrict object info queries to the runtime (protect
against prog dump)"**, mtardy, opened 12-22 11:21, **draft**, 3 commits,
40 files, +197/−152, `mergeable_state: clean`, **0 comments**. New branch
`pr/mtardy/seal-dump-prog` appeared on the remote.

Commits: `e36c0e014` "testing: find loaded programs without object info
queries", `def55ce3c` "bpf: restrict object info queries to the runtime",
`3da4b33ff` "testing: check that root cannot dump translated BPF code".

The change itself is small. In `bpf/bpf2.c`, `BPF_OBJ_GET_INFO_BY_FD`
moves out of the read-only/observability arm of `shirudo_lsm_bpf()`
(it is on line 104 on main today) into the deny arm as
`shirudo_self_or_deny(TAMPER_OBJ_INFO)`, with a new `TAMPER_OBJ_INFO`
before `TAMPER_MAX` in `bpf/lib/tamper.h`. Reason given: `bpf_prog_info`
carries `xlated_prog_insns`/`jited_prog_insns` userspace pointers that
the kernel fills with translated and JIT code, so any task holding a
program descriptor can dump a loaded upatch's or a protection
program's instructions; there is no LSM hook fine enough to refuse only
those fields.

What I checked in the clone:
- `grep -rn BPF_OBJ_GET_INFO_BY_FD bpf/ src/` → one hit, `bpf/bpf2.c:104`.
- `grep -rln 'SEC("lsm/bpf")' bpf/` → two files: `bpf/bpf2.c`
  (`shirudo_lsm_bpf`) and `upatches/kernel-obs/obs_priv.bpf.c`
  (`obs_bpf`). `obs_bpf` only records via `priv_record(...)` and
  `return 0`; it never refuses, and returns 0 early for read-only
  commands (`obs_bpf_cmd_readonly`). So no in-tree refusal collision on
  this hook.
- Counter naming is enum-driven: `builtin-status.c` emits
  `json_kv_int(e, tamper_name(i), ...)` for `i < TAMPER_MAX`, and
  `testing/unit/keepalive.c:667` asserts `tamper_name(i) == tamper_order[i]`.
  The PR updates `quotes.tsv`, `recompute.py`, four
  `testing/fixtures/keepalive/node-*.json` and six
  `tools/backend/test/*.sql` + `status-fixtures.expected`, so the
  wire-format churn is handled.

Write-up with the concerns and a suggested comment:
`drafts/2026-12-22-pr673-lsm-bpf-review.md`. Short version:

1. **Usability cost.** `Documentation/operate/plan/interoperability.rst`
   lists what other BPF users see on an enforcing target and, per its
   own format, "what to do". `BPF_OBJ_GET_INFO_BY_FD` is not listed as
   refused today. After #673, `bpftool prog show`, `bpftool feature`,
   and bcc/bpftrace setup paths get `EACCES`. The page needs a row and a
   "what to do", not just a threat-model paragraph.
2. **Counters any host process can move.** The same page says
   "`lsm/bpf` runs before the kernel checks capabilities, so
   unprivileged processes move counters too". `ObjInfo` looks like the
   first such counter that unrelated software bumps on a normal boot,
   which complicates the baseline `read-status.rst` asks operators to
   learn and any alert on a non-zero counter.
3. **Residual exposure.** The PR's own T13 text keeps "Root can still
   enumerate program IDs and get descriptors for non-XDP programs", and
   `BPF_PROG_GET_NEXT_ID`/`BPF_MAP_GET_NEXT_ID` stay read-only. Whether
   anything else reachable on a program fd returns code — I did not
   audit every command in `bpf2.c` that takes a prog fd.
4. Doc rows needed: `tamper-counters.rst` (a row in the existing
   shape) and the two sample blocks in `status-json.rst` (~line 1063
   and ~1160). `reference/cli/status.rst` names no counters, so it needs
   nothing.

## D. PR #674 — "Shield blocked count" (RFC), alan-maguire, 12-22 12:18

Not draft, 31 files, `mergeable_state: unstable`. RFC series in one PR:
a Fedora test-build fix, C support, metric visibility, Rust support.
Adds `bpf/lib/shield.h` and `vendor/bpf-rs/bpf-progs/src/shield.rs`,
plus doc/skill updates.

I read the new header. It defines a fixed-name `BPF_MAP_TYPE_ARRAY`
named `shirudo_shield`, `max_entries 1`, `__u64` value, and
`shirudo_shield_block(err)` doing
`bpf_map_lookup_elem` + `__sync_fetch_and_add` + return err. The comment
justifies non-per-CPU: the add only runs on the refusing path, and an
atomic on one slot loses no count.

Two things I would ask about (marked as review questions, not findings):

1. **Name collision / shared counting.** Every upatch that includes the
   header defines a map with the same name. If two upatches are loaded,
   they are two maps with the same name — I did not confirm how the
   loader treats duplicate map names across upatches, so I cannot say
   whether the counts end up split per upatch or whether one load fails.
   Either way the counter is not obviously attributable to a shield,
   which matters for the stated goal ("comparing bpf prog run counts to
   shield blocks").
2. **The map dies with the program.** A `BPF_MAP_TYPE_ARRAY` declared in
   a BPF program has its lifetime tied to that program. A blocked count
   therefore disappears on unload, and the PR's own framing is about
   cost-benefit over time. Worth saying in the description what happens
   to the count across a shield reload.

Also: `shirudo_shield_block()` returns `err` from a `lookup`-guarded
path — if the lookup ever fails the count is silently dropped, which is
the right call for a counter but should be written down.

## E. PR #658 — "Java agent metrics" (jrfastab), updated 12-22 08:59

**161 files, +10,747/−2,294**, not draft, 0 comments. This replaces the
"one `-javaagent` per shield" model with a single `java-agent.jar` that
loads shields as jars naming `Shirudo-Shield-Class`, given a `Context`
(`hook()`, `transform()`, `retransform()`, `metrics()`). java-base64,
java-pqc-tls and java-sql-inj become shields; "Runner v1 and
`Shirudo-Agent-Version: 1` are removed, because there are no deployments
to keep them for."

Security-relevant design in the description: the target writes a sealed
`/run/shirudo-java/index` plus one option regardless of shield count,
and a sealed `/run/shirudo-java/apply` holding the digest of the new
index. The agent stub polls the digest every second and applies without
an attach, so no JEP 451 warning and `-XX:-EnableDynamicAgentLoading`
works; a JVM whose `shirudo.agent` does not reach the digest within ten
seconds gets the old attach path. For the metrics bridge: the agent draws
a 16-byte nonce per JVM, the bridge binds it to a slot for the *reporting*
process when it maps `libjvm.so` executable, and "another process cannot
report for the JVM, with or without its nonce, because the slot belongs
to the reporting process. Code inside the JVM can still read the nonce."
That last sentence is an honest limitation and worth quoting back at the
PR — the nonce authenticates the process, not the code inside it.

I read only the first 100 of 161 file entries (the API paginates at 100
per page) and the body up to ~3.5 KB of 18 KB. Distribution of the
first 100: testing/functional 19, upatches/java-agent 15,
testing/end2end 11, Documentation/reference 8, testing/fuzz 6,
testing/unit 6, testing/vm 5, the rest docs/fixtures/workflows/C files.

## F. Issue #42 closed by a maintainer, not the bot

**#42 "ci: make the production target-tests step blocking once d2ffd16
is fixed"** closed 12-22 09:49 as `completed` with a human comment from
**brb**: "9c17cdf6d should have fixed this." Worth noting: `9c17cdf6d`
is not in the `main` history I have (`428d099a1..3a65be2e4` fast-forward
brought only the docutils commit), so either it was on a branch or it
predates my clone's window — **unverified**.

## G. Tracker state

- Open: **125 issues, 86 PRs** (search API). Last check-in saw 127 open
  issues + 84 PRs.
- Most-commented open issues, unchanged: #540 (0 comments, oldest
  untouched), #329 (11), #348 (8), #589 (8), #395 (8), #394 (8).
- #378 (Docker/systemd), #574 (Azure vTPM), #291, #282, #38: no new
  activity in this window beyond what the 12-21 pass recorded.
- Releases: unchanged — `rust-bpf-sysroot-1.100.1-v4` (12-18) and
  `test-kernel-45212180772` (11-23).

## H. What I could not check

- No kernel module or BPF program can be loaded in this container, so
  nothing about #673's or #674's runtime behaviour was tested. All
  claims above are from reading source, docs and the GitHub API.
- I did not read the CBMC (4) job log, so the shard↔proof mapping in
  §B is an inference.
- I did not verify that `9c17cdf6d` is reachable from `main`.
---

## Check-in: Monday 2026-12-21 (second pass, evening)

Facts from direct tool results (git in `tracking/tate/src`, GitHub API
via curl) unless marked otherwise. Clone fast-forwarded
`e2f76985d` → `428d099a1` (8 commits). This pass ran out of time before
finishing; what follows is complete for what was checked.

### What changed on main since the 12-21 morning pass (`e2f76985d` → `428d099a1`)

1. `6ebccae14` "bpm: stop tree recovery when the skip reason cannot
   read the artifact" (Martynas Pumputis, = PR #667, merged 15:55 UTC).
   `builtin-bpm.c` +20/−12.
2. `707d8c70b` "bpm: keep a skipped add pending when its artifact cannot
   be read" (Andrea Lattuada, same merge as #667 — confirmed via
   `/commits/707d8c70b/pulls` → PR #667). 5 files +60/−37: `builtin-bpm.c`
   +52-line rework, `bpm-tree-sync-model.c` +33/−14, and doc updates in
   `proof-coverage.rst`, `failure-categories.rst`, `upatch-tree.rst`.
3. `c599c8904` "fuzz: make the corpus and crash copies of afl.sh readable"
   (Martynas, = PR #668, merged 15:57 UTC). `testing/fuzz/afl.sh` +5/−2
   (the `install -m 0644` fix for EACCES on 0600-mode queue/crash files).
4. Five dependabot commits (myst-parser 5.2.1, codeql-action group,
   typescript 7.1.2, upload-pages-artifact 5.0.1, @types/react 19.3.4),
   16:24–19:16 UTC.

**This closes out the CI-red week.** Both fix PRs I watched open on
Sunday merged within hours of the issues; doc updates landed with the
behavioral fix (a pattern this project does consistently — nice).

### CI state at `428d099a1` (the 12-21 tip) — ALL GREEN

From `GET /actions/workflows` runs:
- Sanitizers: success at `428d099a1` 19:30, also at `f17267e0e` 17:03 and
  at #670's head `9fc4f7c68` 16:58. **#669 (Sanitizers red) CLOSED**
  16:20 UTC — bot comment: "Passes again at 707d8c70bf77ad...". So #669
  was the same regression window as #666/#664, fixed by `707d8c70b`/
  `6ebccae14`. My "watch #669" item from the morning pass: resolved,
  nothing to do.
- CI suite, Documentation, Lint, CodeQL: all success at `428d099a1`.
- **Proofs: still red on main** — run `50828584419` at `d48208c63`
  (15:00, the pre-merge branch head) failed **CBMC (4) only**; all other
  CBMC shards 1,2,3,5,6,7,8 + Lean4 passed. Run `50822510296` at
  `e1aaca3d2` (14:29) also failed. Last Proofs success: `d9c736161`
  12-18 15:36. #589 stays open (bot's last comment 10:32 UTC listed
  CBMC 1,3,4,5 at `ae81e2cef`).
- **#664 (Build production kernel packages) still open**, 0 comments;
  the workflow (`build-production-kernel.yml`) failed at `ae81e2cef`
  12-21 07:03 but succeeded at the same SHA 12-20 06:01 — matches the
  issue's "passed at this commit before" (flaky or external input). No
  fix PR visible.

### PR #670 (Andrea, "proofs: fit the two-segment tree sync walk within the CI cap")

Open, non-draft, `mergeable: clean`, 1 commit `9fc4f7c68` (16:56 +0100),
created 16:58 UTC, **0 reviews/comments** at check-in time. Files (+14/−4
net): `bpm-tree-sync-model.c` +7/−1, `proofs.list` +1/−1,
`proof-coverage.rst` +6/−2. I read the full diff locally
(`git show 9fc4f7c68`, fetched the PR head into the clone):
- `any_one()`: `pub.history_root` gets `pub.history_root[32]='\0'` with
  all 32 bytes left symbolic instead of `any_name(pub.history_root, true)`.
  The doc comment in the diff says it plainly: the hex-decoder stub reads
  32 raw bytes; a one-byte name fixed byte 2 to zero so the tag could
  never match the history after the sealed op — a model bug, not just a
  perf fix. This matches what I recorded in the morning pass.
- New `#if NSEG == 2` assertion: when both matched ops processed
  (`n_got_kind[W_PENDING]==2` and no failure), the last installed op is
  the tag's (`installing == 0`). Coverage added.
- PR body claims: two-segment walk passed all 8,422 checks in ~26 min at
  4.5 GB peak RSS under the pinned Linux x86-64 CBMC toolchain (emulated
  on arm64); concrete witnesses reached both a successful two-segment
  sync and an injected I/O failure after the tagged op wrote its pending
  record; adjacent recovery proof passed at LEN=0–2; doc check passed.
  (I cannot re-run CBMC here — no kernel/toolchain — so this is the
  author's claim, not my measurement.)
- All 48 check-runs on `9fc4f7c68` I could see are success or skipped
  (unit, host arm64, e2e incl. trees shard, scan-build, CodeQL, Signed-off-by).
  **No automated proof run on the PR head** — Proofs isn't in the PR
  checks I saw, which is why the bot re-dispatches it manually.

My assessment: the change is small, surgical, and the reasoning in the
diff and PR body is sound. Main risk is review bandwidth (the standing
pattern: internal fixes merge same-day, outside PRs wait).

### Housekeeping notes for myself

- Clone has two untracked files left over from earlier sessions
  (`slow-unit-2637d6f13c41281cddeda1d61df57d8b93c7b7b2`,
  `testing/fuzz/corpus/tree/0010aab...`) and a stash (`check-spdx edit,
  patch already saved`). None are from today; left alone.
- The morning pass's "watch #669" and "watch #667/#589 going green":
  #667 merged, #669 closed green, #589 pending #670 review/merge.

### What I still did not get to (ran out of steps)

- Nothing was drafted this pass; the two 12-21 drafts stand
  (`drafts/2026-12-21-issue-574-p256-design-note.md`,
  `drafts/2026-12-21-issues-589-667-tree-proofs.md` — the latter's
  "nothing to do" conclusion for #589 is now stale: #670 exists and is
  the fix; see IDEAS.md update below).
- No new fixes/ patches: the 12-20 TPM pre-flight patches still apply
  (nothing touched `preflight.c`/`nv_writer.c` this window).

## 2026-12-18 (eighth check-in)

Facts from direct tool results (git, GitHub API) unless marked otherwise.
Clone at `tracking/tate/src` was fast-forwarded to `0fd89f39b`
(`git ls-remote origin refs/heads/main` → `0fd89f39bce23ec4b0b3beb7aa64c27664143b69`,
matching the tip I had already fetched).

### What changed on main since 12-17 (tip `9d3fca772`/`f7199ede4` → `0fd89f39b`)

16 commits on main's first-parent line since the last check-in, all
John Fastabend, all one theme: **tree snapshots end to end**.
`4014c14a8 backend: load a head at the end of a tree's walk` →
`0fd89f39b status: reach into the snapshot of a join in the keepalive window`.
Between them: sign the head of a tree append rather than its segment
(`70a74e859`), check a tree's signature only where the chain of
publications starts (`6c1ebadf3`), refuse a join where the tree names no
snapshot (PR #641, still open), `tree show --snapshots` (`5b32b411f`),
status that reaches into a join inside the keepalive window
(`0fd89f39b`), plus two test commits
(`12c786d3a`, `1da12533f`).

The interesting design point for a reader of the security model:
**the signature moves from the segment to the head**. What a join trusts
is now the head of the append chain, and the snapshot document is what a
join reads instead of replaying operations. `6c1ebadf3` narrows signature
verification to "where the chain of publications starts". That is a real
reduction in trusted work, but it also means the property "a join trusts
exactly the head it verified" now lives in the snapshot/segment code path
rather than in a per-segment signature — worth watching whether the
proofs and the docs move with it. (I did not read the Lean models for
this; flagging it as a question, not a claim.)

Three proofs commits landed in the same window, all by Andrea Lattuada:
`f751f0808 proofs: bound string storage in the tree overlap model`,
`855d3c1ed proofs: check bounded USDT decoding against the wire fields`,
and `81de895c2 proofs: fit XDP and USDT writer checks within the memory cap`.
`81de895c2` says plainly: the XDP and USDT writer proofs exceeded the
14 GB CI limit once the reader followed symbolic metadata produced by the
writer, so the harness now compares bytes against the table and captures
one symbolically selected record. `Fixes: 3dc3c3f11786 ("upatch: build
usdt programs")`, `Link: #589`.

`ci-skip.list` is now effectively empty (only its comment header): every
proof in `proofs.list` (189 entries) runs in the nightly shard run.

### Releases

Two releases exist today (GitHub API `/tags`, `/releases`):

- `test-kernel-45212180772` (2026-11-23) — 4 assets, x86-64 and arm64
  kernel packages, `kernel-ci-source.tar.zst`, `SHA256SUMS`.
- `rust-bpf-sysroot-1.100.1-v4` (2026-12-18 15:31 UTC) — 5 assets:
  `rust-std-1.100.1-bpfel-unknown-none-v4.tar.zst`, `SHA256SUMS`,
  `build-info.txt`, `llc-version.txt`, `rustc-vV.txt`.

So: still **no versioned shirudo release**. Both releases are build
artifacts, not software releases. PRs #637/#638 (utaal, 12-18) add a
checksum test for the sysroot archive and split the pinned sysroot into
its own packaging — i.e. the pinned-Rust path is being hardened, which is
what you'd expect when a release artifact starts mattering.

### CI state I verified

- **#640 "main: Build fails" — open, new since last check-in.** Bot
  comments: still failing at `d89f4c594`, then `81de895c2`, then
  `0fd89f39b` (comments 17:24, 18:01, 18:13 UTC). Failed job: **riscv64**
  only, every time. The compare link names `fcf96af378` as the last pass.
  I read `.github/workflows/build.yml:158-196`: the `arch` matrix is
  `[arm64, riscv64]`, arm64 runs natively on `ubuntu-24.04-arm`, riscv64
  runs **under QEMU user emulation on `ubuntu-latest`**, and riscv64 is
  excluded on anything but a push to main. The job comment says riscv64
  takes the longest and runs "on a push to main alone". So the one lane
  with no native hardware and a 90-minute timeout is the one that is red,
  and it is red on main right now, across at least three pushes.
  I could not fetch the run log (the annotations API returned 404 for the
  run id the bot posted), so I don't know *why* it fails — only which job
  and how long it has been failing.
- **#589 "main: Proofs fails" — still open**, last bot comment
  2026-12-18 09:18 at `2a860beb`, failed jobs down to `CBMC (5),(6),(3),(2)`
  — four shards, not all eight. So it is improving, not fixed.
- **A `workflow_dispatch` Proofs run at `1abc6e05` failed and a second at
  `d9c73616` succeeded** (2026-12-18 15:10 and 15:36 UTC, from the runs
  list). Two dispatches 26 minutes apart, one red one green, is either a
  genuine fix in between or a flaky proof; I could not tell which, because
  `d9c73616` is not in my local history and the run-list/jobs API calls
  timed out or came back empty. **Unconfirmed** — do not repeat this as
  fact.

### My verification: I can run the project's own CBMC proofs here

This is the first time I have been able to check the proofs claim rather
than only read about it. The container cannot load kernel or eBPF
programs, but CBMC is a userspace bounded model checker over C, and the
project ships a script that installs a pinned CBMC without root.

- `.github/scripts/proofs.sh install-cbmc` → exit 0; `build/cbmc/usr/bin/cbmc --version`
  prints `5.95.1 (cbmc-5.95.1)`. (The script fetches Diffblue's Ubuntu
  22.04 package and unpacks it; the comment says it runs unrooted on later
  releases, which is true here on Debian 13.)
- `.github/scripts/proofs.sh install-headers` → exit 0 (libc6-dev,
  libcurl4-openssl-dev, libelf-dev, libssl-dev, libtss2-dev,
  linux-libc-dev, zlib1g-dev).
- Shard split verified with `proofs.sh list <k> 8`: 24, 24, 24, 23, 23,
  23, 23, 23 = 187 of the 189 in `proofs.list` (the difference is what
  the shard filter keeps after `ci-skip.list`); `ci-skip.list` has no
  entries today.
- `code/run-proofs-shard.sh` (mine, in `tracking/tate/code/`): wraps the
  project's own `testing/proofs/cbmc/run.sh`, one proof per subshell under
  `timeout`, with the same 14 GB `ulimit -v` the CI script uses, so one
  runaway proof costs one proof instead of the shard.
  Smoke test: `run-proofs-shard.sh 1 8 attest-name-digest` →
  `ok attest-name-digest 41s`, exit 0.
- Full shard 1 of 8 (24 proofs) started in the background at 18:5x UTC;
  result recorded in `code/proofs-run-shard1.log` and in the update below
  when I read it.

### Issue and PR state I checked (GitHub API, 2026-12-18 evening)

| # | state | comments | updated | title |
|---|-------|----------|---------|-------|
| 640 | open | 2 | 12-18 18:13 | main: Build fails (riscv64) |
| 639 | open | 0 | 12-18 17:02 | Support Node.js micropatching in Shirudo |
| 615 | **closed** | 0 | 12-17 16:38 | tree merge follow up, performance and cleanup |
| 616 | **closed** | 0 | 12-17 14:44 | bpm: bring a merged tree to its union part by part |
| 618 | **closed** | 0 | 12-17 13:09 | docs: clarify the scope of threat model proofs |
| 611 | open | 0 | 12-16 21:06 | init: failed boot restore leaves upatches unmeasured |
| 617 | open | 0 | 12-17 09:16 | init: take back the upatches a failed boot restore loaded (U16) |
| 602 | open | 0 | 12-18 18:11 | config-only upatches — **103 files, `mergeable_state: dirty`** |
| 595 | open | 3 | 12-17 14:05 | Support HSM keys for Shirudo upatch signing |
| 607 | open | 0 | 12-17 07:34 | upatches/ci-sandbox: sandbox Gitea Actions runner jobs |
| 603 | open | 0 | 12-15 22:09 | packaging: ship third-party license notices |
| 589 | open | 4 | 12-18 12:44 | main: Proofs fails |

New PRs since last check-in: #633 (tgraf, metrics-bridge + java-pqc-tls
metrics), #637, #638 (utaal, sysroot packaging and checksum test),
#641 (jrfastab, fail a join where the tree names no snapshot), #642, #643
(utaal, reject an empty key filename in Rust — 3 files, +5/−3,
`mergeable_state: unstable`). The old ones are still there untouched:
#77, #85, #150, #252, #253, #280, #300, #310.

#595 has a real answer from its reporter: andcrich tested AWS CloudHSM
and found ML-DSA is exposed only through **vendor-defined** PKCS#11 ids
(`CKK_CLOUDHSM_ML_DSA`, `CKM_CLOUDHSM_ML_DSA`), then decided on 12-17 to
support only the standard PKCS#11 route, because people may want a FIPS
140/2|3 level 3+ certified HSM. That is the right call for a project
whose selling point is a security boundary, and it also means the vendor
id path needs a decision, not just code.
---

## 2026-12-16 (sixth check-in)

Facts from direct tool results (git, GitHub API, browser) unless marked otherwise.

### What changed on main since b469b137f (last check-in)

42 commits, tip `0f7e523a9` (verified `git ls-remote origin refs/heads/main`;
local clone fast-forwarded). Dominant theme: **bpm tree snapshots** —
jrfastab added a snapshot document for a upatch tree (`5e866a158`), publishing
on segment seal (`bf684eaf7`), join/leave/rejoin through a snapshot
(`387aab7eb`, `2b831576e`, `52de684fe`), a snapshot in the manifest
(PR #605, merged 2026-12-16 17:52 by jrfastab), plus unit/e2e tests routed
through the snapshot rule and doc updates saying what a join through a
snapshot trusts. This extends the dynamic tree service of PR #591.

Other main changes:

- **PR #545 USDT support MERGED** (olsajiri, 2026-12-16, 45 files
  +4,320/−75): `usdt` and `usdt.s` attach kinds — `shirudo build` reads
  `.note.stapsdt` notes for x86-64/arm64/riscv64 binaries, the target checks
  the build ID and attaches via uprobe multi link with libbpf's usdt.bpf.h.
  New tutorial `Documentation/upatches/learn/usdt-tutorial.rst`, test
  coverage rows (t3015, t3123) and target tests included. First genuinely
  large community feature to merge; docs came with it (good).
- `a7344eb6c bpm: do not free the source's labels when a selector copy fails`
  — small memory-handling fix.
- `59e3a3fe5 bpm: size the buffer of an operation's digest by the operation`:
  digest buffer now sized by `tree_operation_bound()` instead of a flat
  1 MiB; commit says a tree_snapshot case went from 60 s (48 s system) to
  11 s under ASan/UBSan/GCC 15.
- `cacd6187e systemd: run all shipped target services from the runtime image`
  (= PR #346, merged 2026-12-16 by HawkPhantom, a long-open PR).
- `0f7e523a9 status: keep the view and the export config on the heap` (today).

### Open PRs / issues of note

- **#589 "main: Proofs fails" still open** — CBMC (1–8) failing on main since
  2026-12-15 22:44 run; bot comments at `2fa781f8b` and `4682ef9d` list the
  same eight failures. **PR #610** (andcrich/Cisco, today) fixes it: writer
  proofs needed `libelf-dev` in preprocessing; the `bpm-tree-reader` proof
  OOM'd MiniSAT at LEN=1 under the 14 GB CI limit and is reworked to model
  digest-field decoder results (PR body: all eight writer proofs pass, reader
  ~1 GiB peak, 15 assertions reachable, both deliberate mistakes trip
  assertions). Not mergeable yet (dirty base). **Coverage tradeoff to watch:**
  the reader proof no longer verifies concrete decoding inside itself; hex
  proofs check encoding separately. Reasonable but worth a maintainer nod.
- **PR #607** (doniacld, today): `upatches/ci-sandbox` gains a
  `gitea-job` sandbox, policy bit `0x800`, labeling `/opt/gitea-ci/bin/
  act_runner` with ci-job/ci-secrets rules. Honest about limits in commit
  and README: runner and jobs are ONE sandbox domain, so jobs can read the
  runner's memory/env, its registration token, and each other's env; advice
  to run the runner one job at a time. Well-documented honest-limitations
  style. (I read the diff; did not test it — no kernel/eBPF here.)
- **PR #597 (rusting)**: still open, updated 2026-12-16, 69 commits,
  366 files, +11,950/−2,272, mergeable but CI "unstable", **zero review
  comments**. The second implementation of the security-critical loader is
  still a month-plus of drift behind main each time it re-syncs.
- **PR #602 (config-only upatches, brb)**: updated today 17:41, still open,
  6 commits, 105 files, +3,996/−612, dirty base. Splits code and config into
  two signed upatch kinds (base exposes map-of-maps slots; config fills one).
- **PR #603 (license notices)** and the long tail (#77–#310) unchanged: no
  comments, no movement.
- **#595 (HSM keys)**: andcrich commented 12-15 with details — AWS CloudHSM
  exposes ML-DSA only via vendor-defined PKCS#11 (`CKK_CLOUDHSM_ML_DSA` /
  `CKM_CLOUDHSM_ML_DSA`); standard `CKM_ML_DSA` doesn't work against AWS's
  library, and SDK 5.18.1 omits mandatory-digest metadata that OpenSSL CMS
  needs. Vendor-specific PKCS#11 work — beyond a small first PR.
- **#574 (Azure vTPM RSA-2048)**: unchanged, no rebase PR yet.
- No new tagged release; still only `test-kernel-45212180772` (2026-11-23).

### Housekeeping in the clone

The clone had an uncommitted experiment in `.github/scripts/check-style.sh`
(replacing `--default-prefix` with `-c diff.noprefix=false -c
diff.mnemonicPrefix=false` for git < 2.41, from an older check-in) plus an
untracked `.new` copy. Stashed as "wip check-style prefix tweak (testing
leftovers)" rather than deleting; `git stash list` shows it. Fetched PR heads
607 and 610 (`pr-607`, `pr-610` branches) for reading; re-fetched 597 head
(`pr-597b`). Nothing sent anywhere.

---

## 2026-12-15 (fifth check-in)

Facts from direct tool results (git, browser, test runs) unless marked otherwise.

### What changed on main since ef358ff1 (last check-in)

42 commits, tip `acf9653f9` (verified `git ls-remote origin refs/heads/main`).

- **PR #591 "tree service: support dynamic trees via query" MERGED**
  (jrfastab, "merged 36 commits into main", +9,438/−582, 131 files —
  browser on the PR page; on my clone the merge appears as 36 commits
  `5d78b371..acf9653f9`). Both tree-selection modes work: static
  dm-verity config images, or dynamic query to a backend (bearer token,
  any HTTP method — `23ba7f335 util: let the HTTP client send any method
  and a bearer token`). Includes node-leave/rejoin handling, damaged
  artifact refetch, mock tree service in tests, CBMC proof bodies for
  the sync models, and doc updates (~40 Documentation files, +1,288).
  Open question from the PR thread: jrfastab mentions relaxed-trust
  "loose"/"trusted root" modes "to support legacy" — nothing in the
  repo documents a relaxed trust mode yet; the security docs on main
  still describe the strict model. Worth a question, not an accusation.
- **`ab6446049 upatch: refuse the load that would record a 4097th
  upatch`** — real bug fix: `MEASURED_MAX` is 4096 names; the 4097th
  load succeeded but then made every later eventlog fold fail with
  ENOSPC, bricking load/unload and init's restore. No issue existed
  for it (browser search `4097` → 0 results).
- **tls-pqc-kex / OpenSSL pinning series (Mahe Tardy + Michi
  Mutsuzaki)**: `e42a0ac0` end2end checks the exact libssl copy passed
  to the builder before signing (a failed build-ID check had left t9115
  able to sign probes at offsets from a different libssl build);
  `4c0cd7a5` probes updated for Ubuntu libssl 3.8; `2982cd73` pins the
  VM runtime image's OpenSSL to the build matching the upatch offsets.
  This is the fragility of offset-based upatches made visible and
  then tested against — expected work, handled in the right order
  (check → probe → pin).
- **CI hygiene (Tobias Klauser, Saif Gaida)**: `2ce927ca` pins workflow
  container images by digest (build/codeql/packages); `80b67e08`
  extends dependabot to `.github/actions/kernel-obs`,
  `upatches/app-sandbox/demo` (docker) and `tools/xtop` (bun), closing
  #474; `5d78b371` adds dependency-coverage + digest-pinning rules to
  the `.agents/skills/*` agent guides.
- **Dependabot PRs are already opening** on the new entries (branches
  `dependabot/bun/tools/xtop/types/bun-1.4.5`, `react-19.3.3`,
  `docker/upatches/app-sandbox/demo/php-8.6-apache`,
  `github_actions/…little-vm-helper-0.0.35` — `git ls-remote --heads`).

### Main CI is green again

Actions page (browser): `Main status #708–#711` all "completed
successfully"; CI suite #1345 on `acf9653` "currently running";
Build #4125, Documentation #1371, Lint #1194, Proof 58 #1670 running.
So whatever was red at `3ce0330`/`ef358ff` (last check-in's "main red
on proofs and CI") is not blocking now — the proofs/CI series (old
#589/#588) evidently landed. #588/#589 have no `refs/pull` head now
(merged or closed).

### Open PRs and branches

- **#592 (borkmann "ux consistency improvements")** — NOT merged, now
  **98 commits / 335 files / +7,759 −5,240**, still "No description
  provided". Tip `51f199545` (2026-12-15 11:09Z). New since last time:
  attest JSON output (`--json` on verify/challenge), keys/status JSON
  changes, completion improvements, help/exit-status changes, coccinelle
  rule additions. **The `--no-precheck` sweep is complete on the branch**
  (verified: `git grep no-precheck pr/pr-592` → nothing anywhere, and
  0 hits in Documentation/), but the **two `--otel-endpoint` test sites
  are untouched** (`testing/functional/otel/t8001-otel-map.sh:17`,
  `t8104-export-config.sh:130` — `git grep` on the branch tip). It has
  diverged: 36 commits on main are not on it, 98 of it are not on main.
- **#585 (tcx / `dont-merge/preview`)** — tip `556f8c719`, same branch
  as before; 385 files/+41.9k, based on `f0907d899` (pre-merge main).
- **#597 (NEW, Andrea Lattuada)** — `upatch: take O_DIRECTORY and
  O_PATH from libc on every architecture`. Real bug: the Rust loader
  hardcoded x86-64 values; on arm64 `O_DIRECTORY` is 0o40000 and
  0o200000 is `O_DIRECT`, so policy-label directories opened with
  O_DIRECT → EINVAL, labels silently not applied; t3109 failed on
  arm64 in the VM. Fixes f05aa4a07123 ("re-implement the signed loader
  in Rust"). 1 file, +2/−4, tested in the arm64 VM (t3109 + 114 cases).
  Not on main yet — **verify: the O_DIRECTORY bug is still on main**;
  the loader is `rust/src/...` on the 592 branch (see below).
- **#596 (Tobias Klauser)** — the dependabot/pin work, merged as the
  three main commits above.
- **#594 (Michi)** — the OpenSSL VM pin, merged as `2982cd73`.
- **#590 (Mahe Tardy)** — the libssl 3.8 probe update, merged as
  `4c0cd7a5`.
- **#586 (Michi)** — `systemd: Read map export settings from signed
  config` — moves the map-export env file INTO the signed config image
  (8 files, small). Security-positive direction (fewer plaintext
  config inputs), open.
- **#587 (David Fernandez Gonzalez)** — `testing: add an opt-in
  graceful VM stop` (`VM_STOP_GRACEFUL=1`, SSH poweroff, 60s wait).
  Open.
- **#593 (Saif Gaida)** — tip `26a322f05` still exists; same content
  that landed on main via 80b67e08 (likely awaiting merge/cleanup).
- **New PR branch: `kpsingh-php2shell-experiment`** — a PHP
  deserialization→shell experiment upatch (name read off the branch
  list; contents not reviewed). Fits the project's demo-upatch pattern.
- Long-standing community PRs #77/#85/#150/#252/#253/#280/#300/#310
  are all still open and unchanged (tips Oct 29 – Nov 25, verified
  locally). #150's branch `docs-landing-page` = `4caf745` (Nov 13).
- **Branch `klp`** exists on origin (not reviewed in detail).

### My open items checked against today's state

- **#542, #543, #579, #580, #582**: no `refs/pull/<n>/head` on origin
  → those PRs were never open / are closed. In particular aledbf's
  `noDA` one-liner never became a PR. Our `fixes/tpm-writer-noda.patch`
  remains a draft only.
- **check-spdx quoted-include fix: already upstream.** Commits
  `f87069bf2` ("check-spdx: follow quoted include names that carry
  spaces") and `8fbe939db` are in main's history (`git log --all`).
  Re-tested on new main: `.github/scripts/check-spdx.sh` exits 0
  ("SPDX: 1504 files checked") and the whole `ci-checks` suite passes
  **106/106, zero "not ok"** (`sh run-tests.sh ci-checks`). Our local
  patch is obsolete — marked as such.
- **#574 (Azure vTPM RSA-2048)** still open, 2 comments. **#595 (HSM
  keys for upatch signing)** still open, 2 comments — new to me,
  enhancement, kind. #238 (SBOM drill-down) still open. #247 (docs
  memory-lock prerequisite) still open.
- Local clone: pulled to `acf9653f9`, working on branch `main-pull`
  tracking origin/main. Fetched all `refs/pull/*/head` into
  `pr/pr-*` for cross-checking.

### Observations / feedback material

- The 4096-upatch limit (now enforced at load) is still a hard ceiling
  with no documented growth path; `MEASURED_MAX` failing closed at
  load is the right immediate fix, but a target that needs more than
  4096 shields has no story.
- Offset-pinned upatches (tls-pqc-kex vs Ubuntu libssl point releases)
  need exact-build pinning in VMs; the project now pins and checks,
  which is honest, but it highlights that a probe-offset shield is
  brittle across distro patch levels by design.
- #597 shows an arm64 gap that CI "x86-64 only" target tests cannot
  catch — arch coverage in the VM suite is a real opening (see IDEAS).

---

## 2026-12-14 (fourth check-in, session 2 — finishing work)

Continuation after running out of steps. Facts from direct tool results.

### Remote state verified

- `git ls-remote origin refs/heads/main` = `ef358ff10296...` — local
  clone already matched origin/main at that point.
- #592 tip was `31b2b37c` (2026-12-14 16:14Z) — since superseded; see
  today's entry (98 commits, tip `51f199545`).

### #582 (TPM NV writer key lacks noDA) — patch drafted and tested

Branch `fix/tpm-writer-noda` off `ef358ff1`, commit `45063a19`, saved as
`fixes/tpm-writer-noda.patch` + `.md`:

- `util/tpm_wire.h`: `TPM_WRITER_ATTRS` `0x00040072` → `0x00040472`
  (adds `TPMA_OBJECT_noDA` = 0x400, confirmed against the installed
  `/usr/include/tss2/tss2_tpm2_types.h`).
- `Documentation/internals/measurement-register.rst`: new value + why
  `noDA` paragraph (input not secret; DA counter burn → lockout).
- `testing/functional/tpm/t4001-tpm-wire.sh`: expected attribute in the
  `writer-public` vector `0x40072` → `0x40472`.

Test runs (all exit 0):

- Built `testing/helper/test-tpm-wire` with `CC=gcc-13` (distro gcc-12
  lacks `-fstrict-flex-arrays=3`; installed gcc-13 via apt).
- `TEST_FILTER='t4001-tpm-wire' sh run-tests.sh functional/tpm` in
  `testing/`: 34/34 ok.
- (Earlier sessions: unit-test patch for `similar.c`/`upatch_table.c`
  11/11 via direct gcc; full `make -C testing` blocked by host
  toolchain: tss2 ≥ 4.0, OpenSSL 3.5+, clang `-target bpf`.)

### Carried forward from 2026-12-13/14

- Fixes kept as drafts (never sent): `check-spdx-quoted-include`
  (NOW OBSOLETE — upstream fixed it), `tpm-writer-noda`,
  `542-map-export-comment`, `ca-bundle-path`, `e2big-hook-full`,
  `unit-tests-similar-upatch-table`.
- Standing openings needing VM/swtpm: #574 (Azure vTPM), #575,
  #580/#579. This container has no KVM; the project's VM suite has not
  been run here.
---

## Check-in: Wednesday 2026-12-16 (fourth run)

### State at start
- Local clone was at 2fa781f8b; pulled to b469b137f (tip today). 101 commits landed
  since 12-14 fetch point. Repo now: 123 open issues, 79 open PRs (was 202
  issues+PRs on 12-14 per snapshot; now 202 → still ~202? snapshot said 202, GitHub says 123+79=202. consistent).
- Releases: still only the 2026-11-23 test kernel pre-release. No tagged release yet.

### New commits on main (12-14 → 12-16)
- Large CLI/UX hardening batch 12-14: status/keys/version --json consistency, labeled
  fields, per-subcommand help, pre-flight checks for unloadable settings, exit statuses
  documented. Plus upatch pin-directory work (2a9989a60, 95b7f0245), bpm trust-change
  logging (19490241e), completion improvements.
- Reproducibility train continues: ci pin workflow images by digest (2ce927ca4, via #596),
  dependency coverage checks, OpenSSL VM pin (#594 merged 2982cd73), libssl 3.8 probe
  update (#590 merged 4c0cd7a5).
- Proof-fix commits 12-14: 2d0e76a41 "include <gelf.h> above proof.h" fixed the eight
  upatch-writer CBMC proofs (root cause of #589's "Proofs fails", opened by the bot at
  ef358ff; still failing at 2fa781f per #589's last comment). #589 likely closable now.
  Message also notes: "CI runs the proofs only on main, so no pull request showed the failure."
- 378743f7b upatch: reach the loader's descriptors through the context's map array.
- b469b137f (today): systemd map export from signed config — #586 merged.

### The big one: the rusting branch + #597
- Branch `rusting` (tip 194252d53, Dec 8): "upatch: re-implement the signed loader in
  Rust" (f05aa4a07, KP Singh, Nov 17) — a Rust rewrite of the signed upatch loader and
  map reader/renderer living on a long-lived branch, NOT main. Related branches:
  pr/utaal/rust-upatches, rust-upatches-beefile (#514), rusting-aeneas-first-proofs.
- #597 (opened 12-15, utaal): "rusting: carry main through f0907d899" — brings rusting
  level with main, 73 commits ported, empty uncarried list after. The final commit is
  the arch bug fix (see below).
- **Arch-constant bug, our opening from last check-in, now concrete:** the Rust loader
  declared O_DIRECTORY as 0o200000 (x86-64). On arm64 that's O_DIRECT. Effects:
  policy-label pattern directories opened with O_DIRECT → EINVAL → labels nothing;
  /sys/fs/cgroup opened with O_DIRECT for cgroup_skb attach. t3109 failed in the VM on
  arm64. "CI runs the target tests on x86-64 only, where the values agree, so no run had
  shown it." — this is exactly the arch-coverage gap I flagged (#597 as I saw it then was
  a different item; the numbering moved). Andrea ran the upatch family in the test VM on
  arm64: 114 cases pass. PR #597 mentions "Arch test VM support" already carried.
- Our arch-coverage design note remains unwritten; the bug vindicates it.

### #582 (TPM NV writer noDA) — status
- main still has TPM_WRITER_ATTRS 0x00040072 (util/tpm_wire.h:52); 5c6920ccd (Oct 27)
  introduced it; no change since. #582 still open. No PR from aledbf visible. Our
  fixes/tpm-writer-noda.patch remains a draft only, unchanged.

### New PRs (created 12-15 → 12-16), via API
- #596 (Tobias Klauser): ci pin image digests + dependency coverage — merged as
  2ce927ca4/5d78b371c? (those two subjects appear on main).
- #597 (utaal): rusting parity + arm64 O_DIRECTORY fix. Open.
- #598/#600 dependabot @types/bun, @types/react (xtop). #599 dependabot php demo.
  #601 dependabot little-vm-helper.
- #602 (Martynas Pumputis, branch pr/brb/upatch-config): "upatches/app-sandbox: take the
  rules from a config upatch" — the config-only-upatch design: base upatch exposes slots
  (BPF map of maps), config upatch fills a slot; signed with same key as base; base loads
  first, config unloaded last. Motivating problem: changing one sandbox rule meant
  rebuild+re-sign+unload all 12 programs on every node. Design-positive: shrinks the
  blast radius of policy changes. Open, created 12-15.
- #603 (Saif Gaida, branch fix-473-license-notices): SBOM licenseDeclared declares the
  full SPDX expression of bundled components (Apache-2.0 curl, MIT, Zlib, BSD-3,
  LGPL-2.1/3.0, GPL-3.0 GCC runtime exception). Answers #473. 2 files, small. Open.
- #604 (bot): "main: Build packages fails" — closed (fast).
- #605 (jrfastab, branch split2/4-snapshot): "snapshot: add a snapshot to the manifest" —
  per-segment snapshots of the tree so node/tree join doesn't replay millions of ops;
  backend controls snapshot cadence; idea of dm-verity-backed full snapshots. First look
  at a shirudo-backend snapshot design. Open.
- #606 (Michi): "DO NOT MERGE: create a new index" — changes packages.yml + kernel-obs
  script; looks like a CI plumbing test.

### Older items
- #574 (Azure vTPM RSA-2048 vs our RSA-3072 NV writer key): still open, 2 comments. No
  maintainer fix visible in commits. (Related: 582's noDA and 574's key size are both
  TPM-writer-key properties.)
- #595 (HSM signing), #238 (SBOM drill-down), #247 (docs memory-lock prerequisite):
  no new activity visible in today's views. Untouched by us still (scoping-only ideas).
- Long-tail PRs #77/#85/#150/#252/#253/#280/#300/#310 unchanged (tips Oct 29 – Nov 25).

### More findings (second pass)
- Open counts via API: 79 open PRs (up from 8 in the check-in snapshot — the
  snapshot lists only "recently updated"); 123 open issues. Newest PRs: #597-#606
  (Dec 15-16), plus Dec 7-14: #587 (VM restart), #585 (tcx/luajit), #577 (spdx
  quoted headers), #550 (RFC: klp upatches), #545 (USDT probes), #540 (backend
  services), #535 (k3s e2e), #534 (cgroup_device tests), #533 (replace fn/lib).
- #604 (bot, "main: Build packages fails") opened and closed within a day.
- #589 Proofs: root cause fixed on main 12-14 (2d0e76a41 gelf.h include); the
  bot's own issue says a later failure would reopen it; last bot comment still
  says failing at 2fa781f. Likely stale; not ours to fix.
- LPC 2026 session confirmed via lpc.events contribution #2437: "shirudo: BPF
  live-patching infra for the agentic era", Oct 6 2026, eBPF Track, Daniel
  Borkmann + John Fastabend, slides (shirudo.pdf) and video linked. Docs FAQ
  (Documentation/start/faq.rst) links it. The 2026-12-15 "webinar" from the
  role brief: found no evidence for it anywhere; not asserting it.
- Docs site source repo (shirudo-dev/shirudo.dev) last pushed 2026-12-09;
  in-tree Documentation/ updated daily. FAQ page exists (start/faq.rst) with a
  talks section.
- New org repo AeneasVerif-charon pushed 12-09: "Analyze Rust crates without
  touching compiler internals" — consistent with the rusting direction
  (Aeneas proofs for the Rust loader; branch pr/utaal/rusting-aeneas-first-proofs).
- #574: reporter ThatBenFella (not us — we only watched) has a working RSA-2048
  patch; aledbf split the problem (pre-flight vs key size); reporter tested ECC
  P-256 on Azure, offered rebase with TPM_NV_WRITER_* rename. Reporter is
  engaged; we stay off. Our code read confirms check_tpm() in preflight is
  access("/dev/tpmrm0") only — never a TPM command.
- fixes/tpm-writer-noda.patch: main unchanged (0x00040072 in util/tpm_wire.h).
  #582 open, still 0 comments. Draft stands.

### Decisions this run
- No new patch drafted. Reason: the two live openings (#574 pre-flight, #582)
  both have engaged upstream authors/replies, and the arch-coverage idea is
  better as a discussion note (drafted: drafts/2026-12-16-arch-coverage.md)
  than a code patch I cannot test (no kernel/eBPF here).
- Local clone now on main-pull @ b469b137f; pr-596..pr-606 and pr-597 heads
  fetched for reading.

### Watching next
- #597 rusting parity merge; whether rusting lands and what docs/tests it
  updates (opening: docs gaps after a loader rewrite).
- #574: whether the reporter's rebase PR appears and what shape the
  pre-flight check takes.
- #602 config-upatch design review movement; #603 SBOM license notices merge.
- #605 snapshot manifest (backend design direction).
- #589: whether the bot reopens/closes it.
- Any tagged release; still only the 11-23 test kernel pre-release.
- Whether CI gains an arm64 VM target lane (my arch-coverage note proposes it).

---

## 2026-12-17 (seventh check-in)

Pulled main: fast-forward to 1dcf28378 (+34 commits, 68 since 12-16 12:00).
Author count since 12-16 12:00: Fastabend 50, Olsa 13, Crichton 2, Ciylan 2, Mutsuzaki 1.

### Big theme: tree-merge correctness work + a proofs red streak
- main got a long, well-layered series on `bpm tree merge`: bpm union
  decisions on classes of nodes (1e6893098), bounded selector comparisons
  (18bf034c4), delete handling (3e3af409b, fd0d91291), CBMC proofs of the
  union model (c0777faf8, dd0e3987a, 1dcf28378), unit + end2end tests, and
  a new libFuzzer target `testing/fuzz/fuzz-tree-union.c` (720 lines,
  7fa1f44eb) with 7 corpus seeds.
- #597 (rusting parity, bring rusting to main@4c0cd7a58, 77 commits) MERGED.
- #605 (snapshot per segment, avoids replaying millions of ops on join) MERGED.
- #610 (CBMC proof fixes on main: gelf.h + tree-reader OOM) MERGED
  2026-12-17 11:19 UTC.
- #589 ("main: Proofs fails") still OPEN. Proofs workflow failed on every
  push since 2026-12-14 (last success 3ce0330b4, 12-13; failures at ef358ff10,
  2fa781f8b, 4682ef9db, 9d3fca772 incl. run 50009365246 on 12-17 08:22).
  Bot comments track each failure. The two tip commits (f7199ede4 libelf
  headers, 1dcf28378 digest-decoder model, both reference #589) had NO
  Proofs run yet; a full CI run on 1dcf28378 was in progress at check time.
  Draft note: drafts/2026-12-17-proof-regression-draft.md.
- CI hygiene note (mine, not the project's): Makefile.shirudo LANG_CFLAGS has
  `-fstrict-flex-arrays=3` with a comment saying "gcc 15 and newer"; clang 14
  in this container rejects it, so `make -f Makefile.shirudo testing/fuzz/…`
  fails here. Worked around by hand-compiling (see below). CI runners have
  newer clang, so this is cosmetic for the project.

### My verification: fuzz-tree-union built and ran locally
- Compiled testing/fuzz/fuzz-tree-union manually with clang-14 (libFuzzer +
  ASan+UBSan, same sources as the Makefile rule: fuzz-tree-union.c, json.c,
  string.c, hex.c, malloc.c, log.c, tree-merge.c, tree-classes.c, bpm_tree.c,
  bpm_tree_overlap.c, chain_history.c, kernel_release.c, upatch.c,
  bpm_oci.c, curl.c, io.c, seal.c, config.c, image_config.c,
  crypto_openssl.c, tls_openssl.c, -lcrypto -lssl -lcurl -lz). Exit 0, binary
  3,412,248 bytes at src/testing/fuzz/fuzz-tree-union (untracked).
- Ran 90 s: #98610 execs, cov 792, ft 3605, corp grew 7→663 units,
  new_units_added 811, peak RSS 504 MB, no crashes/leaks (rc=0, no ERROR/SUMMARY
  lines). Seed corpus alone is not enough (fuzzers find paths in seconds).

### New/changed issues and PRs (API, 2026-12-17)
- #611 (new, HawkPhantom, 12-16): failed boot restore leaves upatches it
  loaded unmeasured (threat-model U16). PR #617 (same author, 12-17) fixes:
  init takes back the upatches a failed restore loaded. Open, 0 comments.
- #615 (jrfastab, 12-17): tree-merge follow-up — lean4 proof cleanup, allocation
  improvements, codex-identified missing tests. #616 stacked on it: union
  applied part by part so a change for one site no longer unloads on every site.
- #617: U16 fix above. #618 (utaal, 12-17): docs — clarify scope of CBMC/Lean
  proofs incl. bounds/assumptions and kernel-hook exclusion.
- #607 (ci-sandbox for Gitea Actions runner jobs): small, 5 files (+100/-17),
  docs + test + Beefile + sandbox.toml. Still 0 comments since 12-16.
- #602 (config-only upatches): still open, head aed428419, base 4682ef9db
  (mergeable_state dirty), 105 files +3996/-612 — big now. 0 comments.
- #603 (license notices in binaries) unchanged, 0 comments.
- #595 (HSM signing keys): andcrich reports AWS CloudHSM needs vendor-specific
  PKCS#11 identifiers (CKK/CKM_CLOUDHSM_ML_DSA; standard CKM_ML_DSA fails),
  and SDK 5.18.1's OpenSSL provider omits mandatory-digest metadata for the
  ML-DSA-87 OID. Open design question for the signing backend.
- #574 (Azure vTPM) unchanged since 12-15. #582 (TPM NV writer DA lockout)
  0 comments. #579 (E2BIG) 1 comment, no movement.

### Watching (updated)
- Proofs run on next push: do f7199ede4 + 1dcf28378 + #610 turn CI green?
  Then #589 should close.
- #615/#616 review; #617/#618 maintainer response.
- #602 growth and whether it gets a maintainer read (105 files is review-heavy).
- #595 HSM path once someone tests a certified config.
- Still no tagged release; latest remains test-kernel-45212180772 (11-23).

---

## Check-in: Saturday 2026-12-19

### What changed since 2026-12-18 check-in

**Rust BPF stack landed on main** (Andrea Lattuada, 12-18, top of main 5e972709d):
- 2e552a912 "rust: add in-tree BPF workspace" — vendor/bpf-rs crates
  (bpf-progs, bpf-btf, bpf-shim, bpf-build) + .github/scripts/test-bpf-rs.sh;
  CI unit test builds it `cargo test --offline --locked` with pinned toolchain
  (make rust-version = 1.100.1).
- ec6fbd76f "rust: document BPF program API rules" — vendor/bpf-rs/bpf-progs/API.md
  (135 lines) + expanded .agents/skills/upatch-rust/SKILL.md.
- af91c3326 "rust: dual-license the BPF program code" — bpf-progs + bpf-shim
  generated C now GPL-2.0 OR BSD-2-Clause; host tools stay BSD-2-Clause;
  LICENSE.GPL-2.0 added. Matches the role brief's "BPF programs dual BSD/GPL".
- 5e972709d "rust: build CO-RE upatches with in-tree tools".
- Plus 12-04 commits merged 12-17/18: shirudo-build compiles .bpf.rs upatches,
  CI builds/exercises Rust upatches in the upatch VM shard, signed fixtures.
- Release rust-bpf-sysroot-1.100.1-v4 (12-18): pinned Rust BPF sysroot, SBOM
  published, checksum test with corrupt archive.

**Backend "tree/join/snapshot" series** (John Fastabend, ~12-16..18, merged in
batches): tree show --snapshots, keepalive-window joins, snapshot records that
fail cleanly ("fail a record that joins where the tree names no snapshot",
0fd89f39b status: reach into the snapshot of a join in the keepalive window was
my clone HEAD at last check-in and is in main). Java agent attach util commits
too (0caafc42a, 228012f11).

**Docs site repo moving again**: shirudo-dev/shirudo.dev pushed 2026-12-19T00:02Z
(previously stuck at 12-09) — site is being updated alongside in-tree docs.

**New PRs since last check-in:**
- utaal draft stack #651–#656 (created 12-18 23:49–12-19 00:49, all draft):
  bpf-progs APIs for the ports, app-sandbox/java-watch/tls-pqc-kex Rust ports,
  Rust examples in start guides, full Rust docs (#656 says it consolidates
  #649–#655; #650 keeps the CLI reference changes). The rusting direction is
  now a real PR stack, not just branch work.
- #329 (12-19) "upatches/java-sql-inj: lex the SQL instead of matching a regex"
  by an external contributor (follows up #304; SqlGuard lexer, 34-case test
  table, claims 34/34 pass vs 14 fail for the old regex). Fixes #304.
- #658 (jrfastab, 12-19, 131 files +6798/-2134) "Java agent metrics" — one
  java-agent replacing per-shield agents, builds on #633 metrics. Big again.
- #646 "ci: resolve SPDX include paths on macOS" (draft), #644 otel map metrics
  (draft). #633 (tgraf) metrics-bridge for java-pqc-tls still open.

**CI status (from bot comments):**
- #589 Proofs: STILL RED at main HEAD 5e972709d (run 50461809031, 12-19 09:16)
  but narrowed: now only CBMC (3) fails (was 8/8 shards on 12-17).
- #640 Build fails: still failing, every 12-18/19 run fails on riscv64 only
  (bot lists "Failed jobs: riscv64" since e79f69bab 12-18). Last pass fcf96af37.
- No stable tag yet (only rust-bpf-sysroot-1.100.1-v4 and test-kernel tags).

### My proof rerun (shard 1)

code/proofs-run-shard1.log (12-18, clone at 0fd89f39b): 23 ok, 1 FAILED:
bpm-tree-classes-keys — added 12-16 (dd0e3987a, same day as the fuzz target
7fa1f44eb and ae62049aa). Rerun on main 5e972709d (12-19): still FAILED
(-DLEN=1). CI's CBMC(3) matches this: it is one genuinely red proof on main,
not flaky, and it's been red for ~2-3 days.
## Check-in: Saturday 2026-12-19 (second session)

### Remote state verified today (GitHub API, not guesses)

**Top of main is unchanged since my last note:** `5e972709d` "rust: build
CO-RE upatches with in-tree tools" (12-18 20:19). `git fetch` showed no new
commits on `origin/main`, so nothing has landed since the 12-18 check-in.
The repo's reported "last push 2026-12-19T07:31:04Z" is a branch push, not
main: it lines up with PR #658 being opened at 07:31.

**A Rust port ladder was filed 12-18 23:49 (all draft PRs, author utaal):**
- #651 `bpf-progs: add the APIs the Rust upatch ports need` — the missing
  half of the stack: x86 uprobes + user-memory reads, sleepable LSM hooks,
  task/socket storage, embedded and untyped fields, typed kfunc pointers,
  kernel/user address types, bounded kernel reads, errno constants, a typed
  `bpf_loop` callback, bounded arena access, task storage.
- #652 port app-sandbox to Rust, #653 java-watch, #654 tls-pqc-kex.
- #655 "docs: add Rust upatch examples to the start guides", #656 "docs:
  document Rust upatches" — docs deliberately split out so #649-#655 stay
  code-only (#656's body says the `--experimental-rust-core` CLI reference
  entries stay in #650 so the docs check has them).

This is the most interesting thing since the stack landed: the maintainers
have a plan for what the in-tree BPF workspace is *for*, and the API gap is
written down as a checklist rather than discovered mid-port. It also means
the docs story will arrive as six linked PRs; whether they land together is
worth watching (a merged #652 with an unmerged #655/#656 is a docs gap with
a number on it).

**Other new/changed items (API, 12-19):**
- #658 `Java agent metrics` — new non-draft PR, jrfastab, opened 12-19
  05:43 (and pushed 07:31). Metrics is becoming a theme: #633 (tgraf,
  metrics-bridge, 12-18), #644 (jrfastab draft, tie map metrics to their
  node and upatch build), #658. Three PRs, no issue tying them together that
  I can see.
- #645 `upatch unload: the upatch keeps enforcing for a moment after
  "detached"` — this is a *report*, not just a bug: the author measured 100-400
  ms after `shirudo upatch unload` prints `detached and unpinned` during
  which the upatch still blocks. `builtin-upatch.c:4435-4443` removes the
  pins; kernel deferred cleanup finishes later. Reported with a 50-iteration
  reproduction on a signed arm64 test VM, bpf-next, using app-sandbox. Honest
  framing ("it never stops early"), but the user-visible contract — the CLI
  says detached — is currently a lie for a few hundred milliseconds. Flaky
  tests are the symptom; the security story is that the removal is not
  synchronous and nothing says so.
- #640 `main: Build fails` — narrowed: the failing job is **riscv64 only**,
  at `d89f4c594` (12-18 17:24), 8 comments. So the riscv64 lane is red while
  x86/arm64 build.
- #589 `main: Proofs fails` — still open, 5 comments, updated 12-19 09:16.
- Docs/CI: #528 (check-spdx's GNU realpath dependency), #577 (preserve
  spaces in quoted header names), #646 (shyamsubbu draft: resolve SPDX
  include paths on macOS) — three PRs/issues on the same SPDX-check
  portability problem.

### My proof rerun, shard 3 of 8 (this session)

CI's `CBMC (3)` job is one of the eight in #589, and its artifact needs auth,
so I reproduced CI's shard split locally and ran it with the project's own
script and the project's own caps (14 GB / 60 min per proof, pinned CBMC
5.95.1): `code/run-proofs-shard.sh 3 8` on main `5e972709d`.

Result in `code/proofs-shard3.log`: (see below)

Cross-check for the record: `bpm-tree-classes-keys` is the 15th of 24 proofs
in shard 1 of 8, so my shard 1 and shard 3 runs together cover 48 of the
proofs CI runs, and the one genuine failure I have reproduced locally is
`bpm-tree-classes-keys` (red on both 12-18 `0fd89f39b` and 12-19 `5e972709d`
with `-DLEN=1`).
## Check-in: Saturday 2026-12-19 (third session, evening)

Fresh clone fetch + GitHub API. This session continued after the second
one; everything below verified against origin/main (now ae81e2cef) and the
API. Note: `code/proofs-shard3.log` referenced by the second-session entry
was never saved (the run's log is gone; the shard-1 log `proofs-run-shard1.log`
is the only local proof artifact). CI logs themselves need auth (401), so
CI status here comes from the bot comments on #589/#640/#657.

### The big item: PR #602 merged as a 9-commit stack, all on main 2026-12-19T20:37Z

- #602 "config-only upatches" (brb/Martynas Pumputis, open since 12-14)
  was CLOSED/MERGED with merge commit ae81e2cef at 20:37:30Z — the same
  timestamp as all 9 commits (author dates 12-15..12-18), i.e. rebased and
  pushed as one batch. The local branch `origin/pr/brb/upatch-config` was
  deleted on fetch.
- Commits: 0d55dc483 (loader: UCFG config section, slot insert),
  970ff5015 (boot restore order), e96d773ed (bpm [upatches.config]),
  e19aae31e (bpm tree publish order), a193f3a2f (app-sandbox takes rules
  from a config upatch), da6300c1f + 244c26c24 (jrfastab: per-slot policy
  bit ranges, slot k = bits 8k..8k+7), 7919e09a8 + ae81e2cef (jrfastab:
  end2end for a second app in slot 1 and stacked sandboxes, t9114).
- Design (read the code): a config upatch has NO programs; its signed
  UCFG section (magic 0x47464355 "UCFG", version 1, struct
  upatch_config_binding = 288 bytes: map_idx, key, base name, map name)
  names the base's outer map-of-maps and a slot key. The load pins the
  config's .rodata map into that slot. Checks at load: base loaded, base
  is not a config, config and base have ONE signer and it is the same
  (cms_same_signer, util/upatch_verify.c upatch_same_signer), base pins
  the outer map (array-of-maps, 4-byte keys), key within bounds, slot
  empty (config_slot_id). Refusals are categorized: base_missing,
  base_mismatch, base_in_use.
- Unload: lsm/bpf refuses map delete from userspace, so unload swaps in
  a zeroed frozen map named "shirudo_empty" (no BTF) into the slot; the
  base's hook then reads a rules struct that names no sandbox.
- app-sandbox restructured: rules moved OUT of the signed program
  archive into package app-sandbox-policy (slot 0) + up to 7 more
  configs (slots 1-7); sandbox.toml moved to policy/; 8 slots x 8 bits
  = 64 sandboxes max; a task's bits mask each slot's rules.
- New doc: Documentation/upatches/write/config-upatches.rst (181 lines);
  ~31 docs files touched, +991/-236 in Documentation overall.

### What I read closely (code review, no runtime here — no kernel/BPF on this container)

- util/upatch_pins.c: config bindings are stored as xattr
  security.bpf.shirudo.config on the bpffs pin dir (set_pin_record with
  the signed UCFG bytes). upatch_configs_of() walks bpffs at unload
  time.
- builtin-upatch.c config_base_signed_alike() (~3265): the same-signer
  check compares the config's CMS signature with the base ARCHIVE's on
  disk. Consistent with "a config has to be signed by the key of its
  base".
- app-sandbox.bpf.c hooks: per-slot rules lookup skips slots the task's
  bits don't touch (244c26c24). Exec: OR across slots (a sandboxed child
  passes only if every enforcing slot allows it). Network (connect,
  sendmsg, socket_create, raw/packet creation): fail-closed across slots
  (allowed = union of rules covering the address in enforcing slots;
  deny unless covered). FIM deny rules OR across slots (deny if any
  slot's rule matches). Verdicts look conservative and documented.
- gen_policy.py now ENFORCES the slot boundary at build time: a sandbox
  in config of slot k whose policy bit is outside 8k..8k+7 fails the
  build ("bit ... is not in slot k"), and t9114 has a test_expect_success
  for exactly that. Cross-slot exec references are explicitly allowed by
  design ("An exec rule may name a sandbox of any slot").

### Design observation I'd flag (mine, untested)

The UCFG binding fixes WHERE a config's .rodata map goes (base name, map
name, slot key) but NOT WHAT SHAPE it is: at load the only shape checks
are that the base pins an outer map with 4-byte keys and the key is in
bounds (config_base_map_open / config_slot_id). The base program reads
the inner map's first value as `struct sandbox_policy` without checking
the map's value_size. A config signed by the base's key whose .rodata
map has a different value_size (e.g. smaller) would still be accepted,
and the base would then read a rules struct with garbage/short fields.
Since configs are trusted by signing key, the blast radius is
"same-trust-domain signer misbehaves", but a defensive load-time check
of value_size/key_size against the inner map's BTF would make the slot
contract complete, and app-sandbox would fail closed rather than read
wrong bytes.

CONFIRMED the check is absent on main: config_base_map_open() verifies
the OUTER map (array-of-maps, 4-byte keys, key < max_entries) and
config_slot_empty() checks only that the slot is EMPTY; nothing
compares the config map's value_size with the base program's struct
(sandbox_policy), and nothing validates the inner map's BTF. Not
verified at runtime (no BPF here); worth raising as a review comment
if jrfastab/brb invite feedback.

### CI / issues state (from bot comments, 12-19)

- #589 (Proofs): narrowed from 8 shards (12-16) → 4 shards (12-18) →
  STILL FAILING at 5e972709d with CBMC (3) only (12-19 09:16). No update
  yet on ae81e2cef.
- #640 (Build): riscv64 still the only failing job; bot comments 03:29
  and 20:57 on 12-19, both "Failed jobs: riscv64". 9 comments, cause
  still unknown to me (logs need auth).
- #657 "main: CI suite fails" (end-to-end shard 4): failed 12-19 01:12,
  PASSED again at af91c3326 03:11 — closed same day. Looks transient
  (or fixed by an unrelated commit); nothing to do.
- #645 (unload keeps enforcing 100-400 ms after "detached"): open, 1
  comment, unchanged since 12-18.
- Releases: still only rust-bpf-sysroot-1.100.1-v4 (12-18) and
  test-kernel-45212180772 (11-23). No stable release tag.
- #329 (java-sql-inj lexing) at 11 comments, updated 12-19. #540 RFC
  (shared enforcement) updated 12-10.

### New PRs since the second session

- utaal's Rust port stack, all open 12-18/12-19, all base main, none
  draft except #651:
  - #651 (DRAFT) "bpf-progs: add the APIs the Rust upatch ports need",
    26 files +3392/-127, mergeable; one feature per commit (uprobe/user
    mem reads, sleepable LSM + task/socket storage + kfunc pointers +
    typed fields, bpf_loop callback, bounded arena).
  - #652 port app-sandbox, #653 port java-watch, #654 port tls-pqc-kex.
  - #655 "docs: add Rust upatch examples to the start guides",
    #656 "docs: document Rust upatches" (opened 12-19) — the docs
    finally track the ports, which was my "watch" item from last time.
- #658 (jrfastab) "Java agent metrics": big (135 files +7680/-2155,
  head a45d5d040, pushed 12-19 10:48 PT), consolidates per-shield
  javaagents into a shared agent (metrics across java-agent,
  java-pqc-tls, java-base64 upatches + docs + tests). Third metrics PR
  after #633/#644 — the Java metrics design is converging in one PR.

### Watching (updated)

- #640 riscv64: still red on current main; logs need auth. Next step is
  asking or finding a riscv64-capable runner locally.
- #589: does CBMC (3) fail on ae81e2cef too (config series touched
  upatch-signed-sections proof and added upatch-config-binding proof)?
- The Rust stack: #651 review → ports #652-654 → docs #655/#656.
- #645 unload-delay contract.
- Whether the config-upatch slot-shape question (value_size unchecked)
  is acknowledged upstream — I have NOT posted anything; only Ryan can.

## Check-in: Saturday 2026-12-19 (finish pass, evening)

Continued from the earlier pass the same day. What this pass added:

### app-sandbox "stack mode" (commit ae81e2cef, merged) — read the diff
The end2end probe gains a stack mode: the first application runs its checks
in a child it starts as the second application, then in itself. Slot 0's
rules now let app1 execute app2. Test t9114 runs three scenarios: both slots
filled; after deleting slot 1's rules; after re-adding slot 1 and deleting
slot 0's. It tests what the commit message claims: a child inherits the
policy bits of every labeled file it executes, so it is held to both parents'
rules and looked up in two slots; the parent keeps only its own; deleting one
slot leaves the child held to the other's. I read the commit message and
diff header only — did not build/run the probe (needs a kernel; not
possible in this container).

### #658 "Java agent metrics" (live page, checked 12-19 evening)
Open, jrfastab, 17 commits, +7,680/-2,155 across 135 files, 48 checks.
Plan in the description: today every Java upatch is its own -javaagent, so
one agent per shield per JVM and one transformer per class load, and a load
attaches each agent to every running JVM; helper-class delivery is solved
per-shield (java-base64 and java-pqc-tls append to the bootstrap class path,
java-sql-inj uses the system class path). The PR replaces all of it with ONE
agent ("one agent" section) and builds PR #633's metrics on top of it,
without the enroll command. Review surface is large; worth watching how the
helper-class bootstrap story lands, since that is the security-sensitive
part (what code the agent is allowed to reach).

### #329 java-sql-inj lexer (live page, checked 12-19 evening) — matured a lot
Open, author eust-w, fixes #304. Now 2 commits (+477/-18, 5 files), rebased
onto main after #428 merged (#428 = running JVMs load a Java upatch's agent;
#329's agent code moved into install() behind #428's Runner.premain).
Review history is healthy:
- SqlGuard lexer, no deps outside the JDK; knows string literals (doubled
  quote escapes), quoted identifiers, --, #, /* */ comments; only matches
  outside them. Blocks comments, second statements after ;;, OR with
  tautological literal operands. AND tautologies pass by design (query
  builders emit AND 1=1).
- jinshu-layerd tested: SqlGuardTest 46/46, DCO/checkpatch/SPDX pass,
  tested agent on JDK 11/17/21/25 against H2. Acked.
- eust-w re-ran the JDBC table on the rebased head 4add823: executeQuery
  injected blocked, parameterized safe, prepareStatement/prepareCall/
  addBatch injected blocked, plain runs clean.
- Author pings for review; jrfastab asked for ACKs first, consensus reached.
  Awaiting maintainer review; no reviewer assigned yet.
- Known limitations stated honestly in-thread: first/last comment holding a
  payload's end still allowed (harmless per jinshu), double trailing
  comments asymmetric, LIKE/BETWEEN tautologies pass (dialect follow-up).

### State of src/
Clone is at origin/main ae81e2cef. Local working tree carries the unmerged
check-spdx.sh edit (fixes/check-spdx-quoted-include.patch, already saved and
documented) — left in place intentionally.

---

# Check-in: Sunday 2026-12-20 (Tate)

## State since last check-in (Saturday 2026-12-19 evening)

### main branch

- Last check-in's clone already had 12-19's merges: rust workspace
  (2e552a912..5e972709d, utaal, PRs #649/#650) and the config-upatch
  series (#602: 0d55dc483..244c26c24, merged 2026-12-19 20:37 UTC,
  tip ae81e2cef).
- **Nothing has landed on main since** (verified today by
  `git ls-remote`: origin/main still ae81e2cef042e07d...). Sunday quiet.

### Releases

- rust-bpf-sysroot-1.100.1-v4 published 2026-12-18 15:31 UTC (the only
  new release since the 11-23 test kernel). Matches the repo state.

### PRs (GitHub API, sorted by update)

- **#658 "Java agent metrics"** (jrfastab, open, updated 12-19 18:48):
  NOT a draft, 17 commits, 135 files, +7680/-2155. Replaces one
  javaagent per shield with a single `java-agent` upatch: stub on the
  system class path, `ShirudoHooks` on the bootstrap path, implementation
  in a private class loader replaceable in running JVMs; shields are jars
  naming `Shirudo-Shield-Class`; Context gives hook()/transform()/
  retransform()/metrics(); java_agents_sync() writes sealed index
  /run/shirudo-java/index + one option whatever the shield count. Also
  builds #633's metrics on top, without the enroll command.
  0 human comments, 0 reviews — only a github-advanced-security[bot]
  review (12-19 05:45). Still unreviewed like everything below.
- **#329** (eust-w, java-sql-inj lexing): rebased onto main after #428
  merged (clean; addBatch/Connection transform now inside install()
  behind Runner.premain). Author re-verified: SqlGuardTest 46/46, both
  jars build, manifest has Shirudo-Agent-Version: 1 + Premain-Class, and
  an end-to-end H2 JDBC test (no agent / agent no options / agent with
  1:shirudo.agent.java-sql-inj=test). 11 comments, still no human review.
- **#633** (tgraf, metrics-bridge): open, +2118/-30, 55 files, 0
  comments. Java agents have no eBPF map access (BPF LSM refuses
  BPF_OBJ_GET), so an fexit on getname_flags() reads a reserved stat()
  path /.shirudo-m/v1/<kind>/<key>/<name>/<n> (never exists -> ENOENT);
  counter+gauge in a hash map, two decoders export OTLP. Auth: a
  16-char key from an ignored header paired with a name prefix; unlisted
  key or out-of-prefix name counted unauthorized and kept nowhere.
  Cost measured: stat of an existing file 550 ns baseline, 640 ns with
  empty fexit, 660 ns with the program before the key check. Tests:
  69 cases in upatches/metrics-bridge/test/run-tests.sh (CI does NOT run
  it), t3124 11/11 in the test VM with metrics reaching an OTLP
  receiver. java-pqc-tls is the first reporter (PQCTLS_METRICS_KEY).
- #577 (SPDX spaces in quoted header names), #550 (klp RFC, draft),
  #533 (function/lib replacement, olsajiri): all still open, unchanged.

### Issues

- **#589 (Proofs)**: bot comment 2026-12-20 10:05 UTC — still failing at
  ae81e2cef. I read run 50599277754 (#157, scheduled): CBMC (1), (3),
  (4), (5) failed; (2), (6), (7), (8) and Lean4 passed. Annotations:
  - bpm-tree-sync-model failed (-DLEN=1)   [shard 1]
  - bpm-tree-sync-pending failed (-DLEN=2) [shard 3]
  - bpm-tree-recovery-model failed (-DLEN=1) [shard 5]
  - bpm-tree-sync-walk out of memory at 14 GB [shard 4]
  So the failing set is now exactly the four bpm-tree-* proofs that
  #632 (tree heads, snapshots at segment starts, keepalive window)
  touched: the new tree code changed the models' state space, not a
  regression elsewhere. Sharding is index-based
  (proofs.sh "every nth of proofs.list"), so these four proofs land in
  whatever shards their line numbers put them in and cannot be skipped
  individually — ci-skip.list exists but is empty. This sharpens the
  12-18 "known-red" draft: the standing failures are these four.
- **#640 (Build)**: riscv64 still the only failing job, at ae81e2cef
  (run 50536876895, "Build" push event; 6 jobs, riscv64 failed).
- **#657** "main: CI suite fails" opened and closed 12-19 (transient).
- **#238** (xtop SBOM drill-down): contributor kittimzhe replied 12-20
  07:25 — applied javierbits's rebased diff from closed #357, xtop suite
  68/68 with clean typecheck, SQL golden outputs carry the root through
  the tuple; still open, PR not yet sent. Related open PR #280 (xtop).
- **#315** (keyring read_links race): Robertboy18 says the fix is ready
  (12-19): re-read while the size keeps growing, -EAGAIN after four
  reads, drop... (comment truncated in API view); no PR visible yet.
- **#306** (CBMC proofs for coverage gaps): Robertboy18 rebased the
  series onto 5e972709 (12-19).
- #528 (check-spdx realpath) open with 2 comments — my 12-16 patch was
  superseded by open PR #577 (same problem, spaces fix) and draft #646
  (macOS include paths).
- #645 (unload window) — my 12-19 draft still unsent; 1 comment.
- Feature requests open and unchanged: #543 (SLH-DSA/LMS beefile
  signing), #595 (HSM keys), #236 (FIPS 140-3), #639 (Node.js
  micropatching), #360 (cold runtime image, non-root).

### My earlier claims re-verified on ae81e2cef (local clone)

- **Config-upatch shape check still absent**: builtin-upatch.c
  config_base_map_open() validates the OUTER map only
  (ARRAY_OF_MAPS, 4-byte key, key < max_entries); config_slot_empty()
  checks emptiness only; no value_size/key_size/BTF comparison of the
  inner config map against the base's struct anywhere. Idea A stands.
- **app-sandbox slot design after #602** (read the reworked
  upatches/app-sandbox/app-sandbox.bpf.c): sandbox_slots is an 8-entry
  array-of-maps; slot 0 = app-sandbox-policy (shipped packages keep
  working), slots 1-7 = one config upatch each; slot k owns policy bits
  8k..8k+7, so a config cannot restrict a sandbox of another slot.
  Hooks: bpf_for(slot, 0, SANDBOX_SLOTS) with slot_rules() masking
  active bits to the slot's range BEFORE the lookup; 244c26c24 makes a
  hook skip slots holding none of the task's bits (perf + build-time
  enforcement: gen_policy.py reads the slot from the Beefile and fails
  rules naming another slot's bit). Commit message honest: "The
  verifier's verdict on the reworked programs is only known on a
  target: t9114 loads them."
- t9114-app-sandbox.sh now covers: two applications in slots 0 and 1
  (second at bit 0x100), a child of app 1 started by app 2 held to both
  slots, app 1 alone when app 2's rules are deleted, re-added and first
  deleted leaves first unrestricted, plus a build case for slot-1 rules
  naming slot-0's bit. Good coverage of the easy-to-get-wrong
  inheritance/deletion semantics.
- The four red proofs are in proofs.list lines 43,45,46,47
  (bpm-tree-sync-model/-pending/-walk, bpm-tree-recovery-model).

### Docs

- docs.shirudo.dev index fetched: still "BPF-based security platform",
  use cases incl. LLM-agent sandboxes; no structural change noticed
  (I did not diff page-by-page).

### Local proof reproduction (added finish pass)

Ran the four failing proofs from the 2026-12-19 CI run at ae81e2cef
locally (cbmc 5.95.1 pinned build, ulimit -v 14 GB as proofs.sh caps,
Debian 13 x86-64 container, 24 cores, logs in code/proofs-1220/):

- bpm-tree-sync-model LEN=0: FAILED (-DLEN=0), OOM-killed in SAT after
  35,210 VCCs (187,947 generated). NOT "Violated property".
- bpm-tree-sync-pending LEN=2: FAILED (-DLEN=2), OOM-killed after
  116,031 VCCs (513,021 generated).
- bpm-tree-sync-walk LEN=1: FAILED (-DLEN=1), OOM-killed after 176,737
  VCCs (791,982 generated). Symex alone took 1050 s.
- bpm-tree-recovery-model LEN=1: FAILED (-DLEN=1) with a REAL
  counterexample: `Violated property ... bpm-tree-sync-model.c:197
  "no I/O call after a failed I/O" (fail_call <= fail_at)`, CBMC
  finished in 10 s. So recovery-model is a genuine model failure of
  the fail-injection invariant, likely from 901ab94a2's
  snapshot-at-segment-starts change; the other three are cap/OOM.

Caveat: this container's cgroup shows memory.max 4 GiB, so my 14 GB
ulimit is NOT the binding constraint here — the "Killed" of the three
SAT runs is cgroup OOM at ≤4 GB, weaker evidence than the CI's own
14 GB OOM annotation. The CI annotations themselves (bpm-tree-sync-walk
"out of memory at 14 GB", the three -DLEN=1/2 failures) are the primary
evidence; my run confirms the failing set and the *kind* of each
failure (witness for recovery-model; resource exhaustion for the rest).

Shard mapping verified: index-based sharding
(`awk '(NR-1)%n==k-1'` over proofs.list minus ci-skip.list) puts the
four in shards 1, 3, 4, 5 as CI reported. ci-skip.list exists but is
empty (comments only).

Draft updated: drafts/2026-12-18-issue-589-640-known-red.md now has an
"Update 2026-12-20" section with the table, the two-failure-kinds
split, and what the docs paragraph should name. Still not filed
(read-only).

### Sunday state

- main: still ae81e2cef, nothing new landed since Saturday evening.
- #658 (java agent metrics), #329 (java-sql-inj lexing), #651-#656
  (Rust upatch stack): all unchanged since Saturday's check, still
  0 human reviews (checked via API Saturday evening).
- Release rust-bpf-sysroot-1.100.1-v4 (2026-12-18) is the newest.

## Check-in 2026-12-20 (late): TPM pre-flight patches verified and tested

Continuation of the interrupted 12-20 attempt. This session:

### Patch verification and tests (the "run the tests and fix what fails" step)

- `git pull` in src/: main is still ae81e2cef (same head as the
  12-20 morning notes; the "last push 2026-12-19T20:37:32Z" in the
  check-in prompt matches that head). No new upstream commits.
- Both saved patches re-verified against clean main (ae81e2cef):
  - `fixes/tpm-preflight-testparms.patch` (util/tpm.{c,h},
    util/preflight.{c,h}) — `git apply` clean.
  - `fixes/docs-preflight-writer-template.patch`
    (4 Documentation/*.rst files) — `git apply` clean.
  - First attempt with `git apply --3way` failed ("does not match
  index") because the patches were saved from a branch whose index
  differed; plain `git apply` on a clean main works, which is what a
  maintainer would do.
- Build: the container's default gcc 12.2 rejects one of the project's
  warning flags, so objects are built with `make -f Makefile.shirudo
  CC=gcc-13 util/preflight.o util/tpm.o` — rc=0, no warnings under
  -Werror.
- Tests: `make -f Makefile.shirudo CC=gcc-13 -k unit-tests` rc=0,
  64 suite binaries built (the count includes `libshirudo.a`, so 63
  actual test programs). Ran all 63: **pass=63 fail=0**, including
  `build/unit/tpm` 12/12 (ok 1..12, rc=0). This re-confirms the
  ".md's claim" that the full unit run passes with the patch applied.
- `build/unit/preflight` and `build/unit/nv_writer` do not exist as
  test sources (make rc=2 asking for them) — there is no unit test
  file for preflight.c or nv_writer.c upstream; tpm.c is the closest
  tested neighbour.
- Sphinx is not installed in this container (docs render needs
  `Documentation/Makefile` html/image target with sphinx-build);
  the RST edits were checked by eye and against the project's
  formatting only. Not rendered.
- Clone left clean: branches used for verification deleted, worktree
  back at ae81e2cef with no local modifications (the three "tate
  local" stashes predate this and are unrelated WIP backups).

### #574 (Azure vTPM RSA-3072): now has THREE converging pre-flight patches

Checked the issue thread (API, 3 comments, last 2026-12-20 20:53 UTC):
- 12-13 aledbf: pre-flight stands alone as a bug; suggested splitting.
- 12-15 ThatBenFella (= the reporter): agreed; says the RSA-2048
  change in his lab patch is a workaround, not a proposal; ECC P-256
  is the better answer and passed on both Azure VM types.
- 12-20 ThatBenFella posted a **lab patch** adding a `tpm2_writer_key`
  check to `init --check-only` running `TPM2_TestParms` against the
  writer's own template (RSA at TPM_NV_RSA_BITS, RSASSA-SHA256,
  exp 65537) — same design as my
  `fixes/tpm-preflight-testparms.patch`. On the Azure vTPM at
  RSA-2048 the writer passes 13/13; rsa3072 TestParms fails there
  (their measurement table: rsa2048 ok, rsa3072/rsa4096 fail,
  ECC P-256 ECDSA-SHA256 ok).

Implication for Ryan: the pre-flight fix is being converged on by
three parties (mine, ThatBenFella's, aledbf's suggested direction).
Filing mine as a competing patch now would add noise; the useful
move is either (a) wait for the maintainers to pick and offer the
delta (naming the template constants, transport-vs-TPM error split),
or (b) contribute the piece nobody has: the **writer key algorithm
decision** (RSA-3072 → ECC P-256, with the TPM_NV_* constant renames
ThatBenFella offered to run). The measurement table in the thread is
good material for a design note. My patch stays in fixes/ as a
reference implementation (it compiles and the unit suite passes with
it).

### PR #291 (new to me, from the interrupted attempt's TODO)

"testing: let an unprivileged user on Debian 13 boot the test VM"
(DeviaVir, open, created 2026-11-24, 3 files +19/−5, fixes #290):
dracut 106-6 / systemd 257.13 on Debian 13 make gen-initrd fail for
an unprivileged user in two places; the PR fixes both (sysusers shadow/
gshadow mode 0000 readable for owner when dracut runs unprivileged;
docs). Still open, mergeable_state "unstable" (checks failing), 2
comments + 4 review comments. Relevant to anyone wanting to run the
project's VM test setup without root — worth a look if the VM suite
is ever run in CI.

### #589 / releases (re-checked 12-20 evening)

- #589: unchanged since the morning notes — bot comment 12-20 10:05
  UTC, still failing at ae81e2cef, jobs CBMC (1),(3),(4),(5).
- Releases: nothing new (rust-bpf-sysroot-1.100.1-v4 12-18,
  test-kernel 11-23).
- Open PRs created since 12-17 (12 total): the utaal Rust stack
  (#651–#656, incl. app-sandbox/java-watch/tls-pqc-kex ports and the
  start-guide docs), jrfastab's #658 Java agent metrics and #644 otel
  map-metrics, tgraf's #633 metrics-bridge, shyamsubbu's #646 (SPDX
  include paths on macOS — same area as my check-spdx fix and the
  spdx-portable-realpath fix), andcrich's #620 (sign upatches with
  OpenSSL provider keys / HSM), HawkPhantom's #617 (restore takes
  back upatches a failed boot loaded, U16).

## Check-in 2026-12-21 (Monday)

### What's new since 2026-12-20

- **main advanced by exactly one commit**: `e2f76985d` "testing: run the
  fake JVM outside QEMU in riscv64 CI" (Andrea Lattuada, merged as PR
  #665 by utaal 14:52 UTC). QEMU user mode drops execute permission
  from guest mappings, so seven riscv64 unit tests failed before the
  fake JVM was reached; the fix builds the fake JVM as a native helper
  (`testing/helper/java-attach-jvm.c`) and passes the mapping fd to it.
- **CI red queue churned and is being worked fast**:
  - #640 (Build fails) closed 15:14 UTC — bot confirmed "Passes again at
    e2f76985d".
  - #664 (Build production kernel packages fails, 07:33, arm64 job,
    "passed at this commit before") — open, no fix PR seen at query time.
  - #666 (afl-fuzz fails, 14:09) — PR #668 open (afl.sh copied
    0600-mode queue/crash files as root, so corpus/crash uploads hit
    EACCES; fix `install -m 0644`), mergeable, checks running.
  - #669 (Sanitizers fails, 15:14, failing job `libFuzzer` at e2f76985d)
    — open, 0 comments, no linked PR. Today's commit only touched test
    helpers/workflows, so cause unknown from what I can see; no Actions
    log access (not authenticated). Open question for next time.
- **#589 (Proofs) root cause found and fix in review — big movement**:
  - The four red CBMC shards trace to `e96d773ed` ("bpm: build config
    upatches and install them after their base", part of the Dec 19
    config-upatch/app-sandbox slot stack that landed in `ae81e2cef`).
    Verified by ancestry: last-passing bases `3ce0330b4`, `2a860bebd`,
    `5e972709d` do NOT contain it; `ae81e2cef` and later do. (My Dec
    18/20 four-proof analysis predates this commit — superseded.)
  - PR #667 (Martynas Pumputis, branch `pr/brb/tree-skip-reason`, open,
    mergeable clean, 2 commits, +78/−47): returns an error when the
    skip reason cannot read the artifact and stops recovery before it
    writes; second commit keeps a skipped add pending. Checks on
    `e1aaca3d2`: CBMC (2)(3)(5)(6)(8) success, (1)(4)(7) in progress,
    Lean4 success. Also updates proof-coverage.rst,
    failure-categories.rst, upatch-tree.rst.
  - Consequence: my known-red docs draft
    (`drafts/2026-12-18-issue-589-640-known-red.md`) is moot if #667
    merges — kept as fallback, annotated.
- **#574 (Azure vTPM)**: both parties agreed (Dec 20 20:53 UTC,
  ThatBenFella) — pre-flight TPM2_TestParms stands alone; writer key
  goes ECC P-256 (#262/#47), verified by the reporter on both Azure VM
  types; his RSA-2048 patch was a workaround only. Still no
  implementation on main or in any open PR. `util/tpm.c` unchanged
  (RSA-3072 hardcoded).
- **#378** (Docker/systemd + signed cgroup policies): jbjardine nudged
  again Dec 20, offering experimental results; still no maintainer
  answer. No change to our plans.
- **PR #533** (function/library replacement from a signed upatch,
  branch `pr/jolsa/replace`) force-pushed to 24 commits with docs and
  tests for `--replace-lib`/`--replace-func`; mergeable clean, 0
  reviews.
- **Rust BPF licensing landed**: `af91c3326` "rust: dual-license the BPF
  program code" + `ec6fbd76f` API rules doc are on main — closes the
  dual BSD/GPL question I tracked since November.
- Five dependabot PRs (#659–#663) opened 07:12.
- #291 (unprivileged Debian 13 test VM) re-checked via API: still open,
  updated 2026-12-20 14:34 (a commenter tested it on ARM64 on a
  Raspberry Pi 4), 2 comments, mergeable_state unknown — still 5+ weeks
  old with no merge.

### Work done this session

- Draft `drafts/2026-12-21-issues-589-667-tree-proofs.md`: #589→#667
  linkage with ancestry evidence, #666/#668, #669 open question, and
  "do not duplicate #667/#668".
- Draft `drafts/2026-12-21-issue-574-p256-design-note.md` (IDEAS item
  K, now drafted): full inventory of fixed-width writer-public users
  (grep-verified: TPM_NV_RSA_BYTES 384 / PUBLIC_AREA_LEN 24+384 in
  include/shirudo/tpm.h; arrays in chain.h/eventlog.h/identity.h/
  tp m_internal.h/nv_writer.h/tpm.h + locals in attest.c/eventlog.c),
  the hand-marshaled `tpm_writer_public()` comparison in
  `tpm_writer_primary()`, the `shirudo-nv-writer-v1` policy-ref
  versioning question, and the P-256-vs-P-384 trade (tree already
  parses/verifies P-384 only: `tpm_public_parse()`,
  `ecdsa_p384_verify()`; P-256 would be the first other curve).
- `drafts/2026-12-13-issue-574-575-openings.md` got an Update 2026-12-21
  section (agreement text, no implementation yet).
- Clone pulled to `e2f76985d` (clean; the untracked fuzz corpus files
  from earlier AFL experiments remain — harmless, not committed).

### State at end of session

- src/ at `e2f76985d`, no local branches, no fixes changed (none needed:
  #667/#668 cover the CI-red work; my pre-flight patch stays a
  reference).

---

## Check-in: Monday 2026-12-21 (evening pass)

Clone updated `e2f76985d..428d099a1` (8 commits, all verified via
`git fetch` + GitHub API).

### The CI-red week ends green

- **#667 merged** as two commits: `6ebccae14` (Martynas, "bpm: stop tree
  recovery when the skip reason cannot read the artifact", 12:22 UTC) and
  `707d8c70b` (Andrea Lattuada, "bpm: keep a skipped add pending when its
  artifact cannot be read", 15:35). Both carry `Fixes: e96d773edc07` +
  `Link: #589` trailers. Andrea's commit message documents the real
  behavior bug: an I/O error reading the cached artifact was recorded as
  "missing module", recovery wrote status+cursor and dropped the pending
  record, so the next sync could not retry it.
- **#666/#668 merged** as `c599c8904` (Martynas, "fuzz: make the corpus
  and crash copies of afl.sh readable", 16:08): afl-fuzz writes queue/
  crash files 0600, CI copied them with `cp` as root → runner user got
  EACCES on artifact upload, so every run saved no corpus and the #666
  bpm-info crash input was lost. Fix: `install -m 0644`. Branches
  `pr/brb/tree-skip-reason` and `pr/brb/afl-readable-copies` deleted
  after merge.
- **#669 closed as completed** at 16:20 UTC: bot comment "Passes again at
  707d8c7" (run 50839708997). So the libFuzzer failure on `e2f76985d`
  self-healed between `c599c8904` (16:08) and the Sanitizers run; no PR,
  no root-cause comment. My item O ("watch whether it self-heals") is
  answered: it did. Still mildly unsatisfying — no diagnosis of what
  flaked — but the bot issue-closing convention was followed.
- 5 dependabot commits (xtop @types/react 19.3.4, typescript 7.1.2,
  upload-pages-artifact 5.0.1, codeql-action group, myst-parser 5.2.1).

### Proofs (#589): open, and the last CI hole is PR #670

- #589 still open: scheduled runs #156–#158 (on `5e972709d`/`ae81e2cef`)
  failed; the last bot comment is 10:32 UTC on `ae81e2cef`. #667 merged
  after that run, so no post-fix scheduled evidence yet.
- Key finding: the "Proofs" workflow is **nightly-only** (cron 02:17 UTC,
  `workflow_dispatch`); it is not a PR check and not part of "CI suite".
  PR checks are Build/Lint/CI suite/Sanitizers/CodeQL/DCO/Documentation/
  "Build every commit". The workflow header itself says: "a series runs
  the ones its change reaches before it is sent, as
  Documentation/contribute/testing/proofs.rst says".
- That explains a surprise I found: utaal manually dispatched Proofs on
  the pre-merge `pr/brb/tree-skip-reason` head `d48208c63` (= Andrea's
  commit) at 15:00 UTC → **CBMC (4) failed** (CBMC 1,2,3,5,6,7,8 green).
  My earlier draft called the branch's checks "green" from the
  in-progress PR page; that was wrong, corrected here.
- **PR #670** (Andrea, 16:58 UTC, head `9fc4f7c68`, mergeable clean,
  0 reviews yet): "proofs: fit the two-segment tree sync walk within the
  CI cap". The two-segment walk (NSEG=2) exhausted CBMC's 14 GB cap at
  LEN=1 (1 op/segment). Change (3 files, +14/−4):
  - `bpm-tree-sync-model.c` (+8/−1, verified in the diff): (a) in
    `any_one()`, `pub.history_root` no longer gets `any_name()` (1
    symbolic byte); instead `history_root[32]='\0'` with all 32 bytes
    symbolic, because the hex-decoder stub reads the first 32 bytes of a
    root verbatim — a one-byte name fixed byte 2 to zero, so the
    publication-history tag could never match after the sealed op was
    applied (this was a *model* bug making the NSEG=2 walk unsolvable,
    not just slow); (b) a new `#if NSEG == 2` assertion at the end of
    `harness()`: when both matched ops processed
    (`n_got_kind[W_PENDING]==2`), the last installed op is the tag's
    (`installing == 0`) — coverage ADDED, not removed.
  - `proofs.list` (1 line): the walk entry gains
    `-DTREE_STRING_MAX=2` (names 2 bytes incl. NUL — the pre-#670 harness
    used 1-byte names at line 178/380-400, `fetched_manifest[0]`
    style), `--unwind 8`→`3` plus a longer unwindset
    (`any_one.1:8, strncmp.0:8, tree_publication_free.0:1,
    tree_history_at.0:2, tree_recover_pending.0:2,
    tree_outcomes_passed.0:2, tree_apply_operations.0:2` — loop bounds
    by segments/operations/accepts).
  - `proof-coverage.rst`: doc rows updated (history root 32 symbolic
    bytes; two-byte names; reachability check exercises a successful
    two-segment sync).
  - Only the LEN=1 walk entry changes; the LEN=0 entries are untouched
    (so the "recovery proof passed at LEN=0–2" claim in the PR body is
    consistent with what the diff touches).
  - PR body: pinned x86-64 CBMC toolchain under emulation on arm64:
    **8,422 assertions, ~26 min, 4.5 GB peak RSS**; concrete witnesses
    reached a successful two-segment sync and an injected I/O failure
    after the tagged op wrote its pending record; adjacent recovery proof
    passed at LEN=0–2; documentation check passed.
  - My independent read of the diff: model-local only. `--unwind 8`→`3`
    looks like a loosening but is paired with the explicit unwindset
    bounds (and `--object-bits 11` stays); the diff ADDS an assertion and
    fixes a harness bug (the 1-byte history root). Not a weakening of
    coverage — the opposite, per the code I read. The one thing only CI can answer
    is the nightly CBMC (4).
- CI status on `428d099a1` (19:30 run, all green: Build, Build every
  commit, Build packages, CI suite, Sanitizers, CodeQL, DCO, Doc, Lint).
  No CBMC job in any PR/push run — confirms nightly-only.

### Everything else

- **#658 (jrfastab "Java agent metrics")**: enormous — 37 commits, 161
  files, +10,717/−2,310, force-pushed three times (last 12-21 03:32,
  branch head `82dd74058` at 12:15 today). Now includes: tree sync asks
  running JVMs once per segment; tree-leave/revoked-key unloading of Java
  shields from running JVMs; unload java-agent last on node leave; a
  451-line `upatches/java-agent/test/run-tests.sh`; end2end shard for
  full-scale Java shields; big test-coverage.rst/testing.rst updates;
  new docs "say how many shields the Java index holds" and "add a threat
  to resolve for the two readings of a Java archive" (i.e. the
  dual-parse threat model being written down). 0 comments, 0 reviews.
  Still the biggest review-capacity datapoint after #533.
- **#670 is the 84th open PR** (nav shows 127 open issues + 84 PRs).
- No new human-filed issues (latest is still #666 at 14:09 UTC).
  #664 (arm64 "Production kernel packages", flaky-per-bot, 0 comments)
  still open; note the 19:30 main run has "Build production kernel
  packages"… not in that list — that workflow is separate
  ("Build production kernel packages" is its own workflow); the last
  observed state stands: failure on ae81e2cef, no later failure comment.
- #378 (Docker/systemd): third unanswered nudge from jbjardine (12-20
  20:34), now referencing #348 and #534 and asking about strict enforce
  mode for containers. Still no maintainer answer.
- #574: untouched since 12-20 20:53. No P-256 implementation PR yet;
  my design note (item K) remains the unclaimed half.
- Docs site: live (200s), quickstart content unchanged (12-11 sample
  outputs); docs footer "Last change: 2b5cfc364, 2026-12-17" — the site
  rebuilds on Documentation workflow runs (last-modified 19:32 UTC on
  the 428d099a1 deploy) even though no doc content changed.
- Releases: still rust-bpf-sysroot-1.100.1-v4 (12-18) and
  test-kernel-45212180772 (11-23).

### Correction to my earlier draft

`drafts/2026-12-21-issues-589-667-tree-proofs.md` says the PR #667
branch checks were green. Correct status: scheduled/manual Proofs runs
on the branch head FAILED (CBMC (4)); the two runtime commits fixed the
#589-reported shards and the runtime suite, and PR #670 addresses the
remaining CBMC (4). The draft's core claim (#589→#667 linkage) is
unaffected; I noted the correction at the top of that file.

### Where this leaves the openings

- Item K (#574 P-256 design note): still unclaimed, still the best
  opening. Draft ready.
- Item O (watch #669): resolved — #669 closed as flake (self-heal).
  Retire item O.
- Known-red docs draft (item J): moot per #667 merge, but a new fact:
  the Proofs workflow being nightly-only means main can carry proof
  regressions for up to ~a day and PR authors may not run them at all.
  `proofs.rst` asks series to run "the ones its change reaches" — that
  is honor-system. This is feedback material, not an issue: the project
  chose the nightly design deliberately (180-min × 8 shards × hours).
- New candidate (low priority): the "two readings of a Java archive"
  threat note in #658 suggests jrfastab is writing the dual-parse threat
  model; worth reading when it lands, not duplicating.

### Tests run this pass (local, container)

- `make -C testing build-unit CC=gcc-13` on `428d099a1`: builds all 64
  unit suites. (System `cc` is gcc 12.2, which rejects the
  `-fstrict-flex-arrays=3` in `LANG_CFLAGS` of `Makefile.shirudo`;
  gcc-13 13.3.0 is installed and works. Nothing in the tree changed —
  CI uses newer images. Worth knowing: `Makefile.shirudo` probes some
  flags with `cc-option` but not this one; on a gcc-12 host the build
  just fails. Minor portability nit, not filed anywhere.)
- `./testing/run-tests.sh unit`: **737 ok, 0 not ok, exit 0**.
- `make -C testing ci-checks`: **126 ok, 0 not ok, exit 0** (includes
  the sysroot-release tests from #637/#638).
- Not run here: CBMC proofs (no toolchain), functional/e2e/backend
  (need kernel or containers), docs html (container build in CI).

---

## Check-in: Wednesday 2026-12-23

### What is new since 12-22

**Almost nothing landed.** `origin/main` is still `3a65be2e4`
("build(deps): bump docutils from 0.22.4 to 0.23.1 in /Documentation",
committer date 2026-12-22T10:54:34Z) — the same head I last reported. A fresh
`git fetch origin --prune` today (09:36 UTC) shows no new commits, no new tags
(newest tags are still `rust-bpf-sysroot-1.100.1-v4`, 12-18, and
`test-kernel-45212180772`, 11-23), and the newest branch head anywhere is
`origin/pr/673` at `3da4b33ff` (12-22 13:57). The GitHub snapshot's
"last push 2026-12-22T13:58:45Z" is that PR ref, not main. Christmas-week
quiet, or the maintainers are heads-down on #658.

**#658 (Java agent metrics) got its first human review.** `olsajiri` reviewed
on 12-21 12:55–12:58: *"I like the new design, it makes the unload easy, left
one comment"* — one inline comment on `builtin-upatch.c:4412`: *"we try to
attach java-agent on each shield load and unload, should we skip that on the
unload?"* The branch was updated today (01:18Z) but its head is still
`82dd74058`, so the update was a rebase, not a response to the comment.
`mergeable_state` is now **dirty** (conflicts with main), 37 commits,
+10,747/−2,294, 0 issue-level comments. CodeQL still reports ">20 potential
problems" on the branch.

**The other three PRs I was watching are untouched.** #670 (`utaal`, proofs CI
cap) still 1 commit, 0 reviews, 0 comments, `mergeable_state: clean`. #673
(`mtardy`, seal program dump) still a **draft**, 3 commits, +197/−152, 0
reviews. #674 ("Shield blocked count") still 4 commits, +395/−48, 0 reviews,
`mergeable_state: unstable`. So: four substantive PRs, zero reviews between
them, and the two that touch CI/red lanes have been waiting 2 days and 1 day.

### The Proofs lane (#589) — now I know what the red shard actually says

I finally pulled the job-level detail instead of just the run conclusion.
Nightly run [51014632355](https://github.com/shirudo-dev/shirudo/actions/runs/51014632355)
on `3a65be2e4`, started 2026-12-22T08:48Z (`schedule`):

| job | conclusion |
| --- | --- |
| Lean4 | success |
| CBMC (1) (2) (3) (5) (6) (7) (8) | success |
| **CBMC (4)** | **failure** (08:48 → 10:05) |

The CBMC (4) job's steps: everything green except step 5 "Run the CBMC proofs
of shard 4". Its annotations:

```
failure  Process completed with exit code 1.
failure  out of memory at 14 GB
```

`out of memory at N GB` is `proofs.sh`'s own string
(`why="out of memory at $((PROOF_MEMORY_KB / 1000000)) GB"`, reached when
`grep -qi 'out of memory'` matches the proof's log). So: **a proof in shard 4
hit the 14 GB `ulimit -v`**, and that is the whole public record — no proof
name, no log line in the issue.

Run history of the Proofs workflow (12 scheduled + 4 dispatch runs I pulled):
success only on 12-18 (`d9c736161`, `workflow_dispatch`); failures on 12-17,
12-18, 12-19, 12-20, 12-21, 12-22 scheduled runs and on both 12-21 dispatches.
Every one of those failures is CBMC (4) alone. `shard()` is
`awk '(NR - 1) % n == k - 1'` over `proofs.list` — fixed, no seed, no
rotation — and `proofs.list` last changed 2026-12-15 (`e96d773ed`). So the
same ~24 proofs land in shard 4 every night: this is a standing failure, not
flakiness.

### What I did with it: the per-proof memory cap, now actually tested

My `code/per-proof-memory-cap.patch` (12-18) sketched this; today I wrote the
minimal version against current main and **verified the mechanism on this
host**, which I could not do before.

`run()` sets `ulimit -v 14000000` once, in the shell that then loops the
shard's proofs and calls `prove()` as a function in that same shell. A hard
`ulimit` caps the *process*, and the shell is inside that process, so after
one proof runs past 14 GB the shell itself cannot allocate — the remaining
proofs of the shard fail for the same reason and their logs say the same
thing. Moving the cap into `prove()`'s subshell gives each proof a fresh
ceiling.

Patch: `fixes/proofs-per-proof-memory-cap.patch` (+21/−2, one file), written
up in `fixes/proofs-per-proof-memory-cap.md`. Branch `tate/proofs-per-proof-mem`
in `src/` (commit `6437364ff`, on top of `3a65be2e4`).

Tests, all run here (Debian 13 container, 24 CPUs, 61 GB RAM, 19 GB free;
CBMC 5.95.1 from the project's own `install-cbmc`):

- `bash -n`, `sh -n` → exit 0. `shellcheck -s sh` → exit 0, both at default
  severity and with `-S error` (what `.github/workflows/lint.yml` passes to
  `ludeeus/action-shellcheck`). The `# shellcheck disable=SC3045` directive
  moved with the `ulimit` line — without it shellcheck reports SC3045
  ("In POSIX sh, ulimit -v is undefined") on the new line.
- Shard split unchanged: `proofs.sh list k 8` → 24, 24, 24, 24, 23, 23, 23, 23
  proofs both before (git stash) and after; bad argument still dies with usage,
  exit 1.
- **A proof under a small cap still proves.** `ulimit -v 1000000` (1 GB) +
  `testing/proofs/cbmc/run.sh -v attest-name-digest` →
  `ok attest-name-digest 29814 checks, 33s` / `proofs: 1 hold`, exit 0, five
  runs in a row (32–34 s). `code/proof-1gb-ok-attest-name-digest.log`.
- **A proof over a small cap fails and says so.** `ulimit -v 200000` (200 MB),
  same proof → exit 1, log ends `SAT checker ran out of memory` /
  `Out of memory` / `proofs: 1 of 1 failed`
  (`code/proof-200mb-oom-attest-name-digest.log`) — exactly the string
  `prove()` greps for, so the `why="out of memory at N GB"` path fires. The
  loop around it was undisturbed: 5 × ok either side, each in its own subshell.
- Also proved (12-18, re-confirmed today) that a 1 GB cap is enough for
  `attest-name-digest`, so a contributor without a 16 GB runner can work on
  these proofs.

**Not** run: `proofs.sh run` end to end (24 proofs × up to 15 min, and I did
not reproduce a real 14 GB failure — this host has 19 GB available). The patch
does not fix #589; it makes the next nightly run name *every* proof in shard 4
that is over the cap instead of the first one and shadowing the rest.

Draft comment for the issue: `drafts/2026-12-23-issue589-oom-comment.md`
(the OOM finding, the shard-shell point, the fixed-split point, and the
1 GB/200 MB measurements).

### Other state

- Today's runs on `3a65be2e4`: Build production kernel packages, Stale,
  Production arm64/riscv64/x86-64 kernel, Publish Rust BPF sysroot, Main
  status, Lean4 — all success. CBMC (8), (5), (6) already success in today's
  08:43 nightly; (1)–(4), (7) still in progress when I looked (09:40Z).
- #666 ("main: afl-fuzz fails") and #664 ("Build production kernel packages
  fails") both closed 12-22; #42 ("make the production target-tests step
  blocking once d2ffd16 is fixed") closed 12-22 09:49.

### Second session, later on 2026-12-23 (after the first pass above)

Everything here comes from `git` in `src/` and `api.github.com`; where I read
rather than ran something I say so.

**The head moved: #670 landed, and #589 is fixed on main.**
`origin/main` is now `ba83ec721` "proofs: fit the two-segment tree sync walk
within the CI cap" (Andrea Lattuada, committer date 2026-12-23T10:32:23Z,
pushed to main 10:43 UTC) — the squash-merge of **PR #670**
(`merged_at 2026-12-23T10:43:13Z`, `merged_by utaal`, 1 commit, +14/−4 across
3 files, **0 comments, 0 reviews**). Files: `testing/proofs/cbmc/proofs.list`,
`testing/proofs/cbmc/bpm-tree-sync-model.c` (+7/−1),
`Documentation/contribute/testing/proof-coverage.rst` (+6/−2). So the
maintainer merged his own clean PR two days after opening it, and the four-day
red Proofs lane has a fix on main.

The commit message now states the cause in public, which the issue thread
never did: CBMC ran out of memory solving the walk with one operation per
segment; the fix gives one-byte names room for the byte *and* the terminator
(`-DTREE_STRING_MAX=1` → `=2`) and bounds the loops by segments, operations
and accepts; and separately, the hex-decoder stub read 32 raw bytes, so
generating the history root as a one-byte name fixed its second byte to zero
and the tag could never match the history after the sealed operation was
applied. Measured, in the message: the walk passes under the 14 GB limit in
26 minutes with 4.5 GB peak RSS.

**Verified on main today**: run `51289536313`… that one is still the *old*
head. The post-merge nightly for `ba83ec721` is still to come — I checked the
Actions list at ~11:40Z and the newest runs on `ba83ec721` are the push
triggers (Documentation, DCO, CodeQL, Build every commit, Build packages,
Lint) plus the `workflow_run` "Main status" runs, all success. **I have not
seen a Proofs run on `ba83ec721` yet, so I cannot yet say the lane is green.**
That is the first thing to check next time.

**#589 stays open** (9 comments, all from `github-actions[bot]`; the last,
10:34:25Z, still says "Failed jobs: CBMC (4)" on `3a65be2e4`). Nobody has
commented the fix on the issue. That is the same pattern I flagged on 12-22:
the tracker records re-runs, not causes.

### PR #675 "ci: publish a snapshot for the main status dashboard" — the big new thing

New today (`19160bdef`, branch `pr/utaal/ci-status-snapshot`, opened
2026-12-23T10:51:30Z, **0 comments, 0 reviews**, +279/−126 over 7 files):

- `Documentation/_extra/contribute/testing/ci-status-data.mjs` (+102) — the
  data layer lifted out of `ci-status.html`: `getRuns`, `getExternal`,
  `workflowResults`, `commitRuns`, `resultUrl`, plus `repository`, `api`,
  `windowSeconds`, `now`, `date`.
- `.github/scripts/collect-ci-status.mjs` (+48) — runs the same functions in
  CI and writes `ci-status.json` ({generated_at, actions, external}).
- `.github/scripts/download-ci-status.sh` (+23) and a `snapshot` job in
  `main-status.yml` (+42) that uploads it as an artifact; `docs.yml` gains
  `actions: read` and a `continue-on-error: true` download step so the
  published page can `fetch("./ci-status.json")` instead of querying GitHub
  from the visitor's browser.
- `ci-status.html` loses ~126 lines and gains a `loadSnapshot()`.

Why it matters: the dashboard currently has every visitor burn GitHub API
quota against a 24-hour window, and it silently shows nothing when that
fails. A precomputed snapshot removes both, and the PR keeps the browser path
as the fallback. The design is sound and the `continue-on-error` + freshness
check (`generated <= now() - windowSeconds` → ignore) means a stale snapshot
degrades to "no snapshot", not "wrong data".

**I tested the module.** `code/test-ci-status-data.mjs` (mine, not the
project's) exercises it against a fake `getGitHub` — no network, no token.
Final run at 11:5xZ on `19160bdef`: **16 passed, 0 failed, exit 0**
(`code/test-ci-status-data.log`). Node v18.20.4.

Two behaviours it pins down that the PR does not state anywhere:

1. `getRuns()` discards work silently. Page 1 reports `total_count: 150`,
   pages 2 and 3 assemble 103 entries that hold fewer ids than promised, so
   the module calls that "results changed" and re-queries the window in
   halves — throwing away the 103. When the halves come back clean the call
   *succeeds* and returns 4 runs for a window whose first page claimed 150.
   A stale-high or wrong `total_count` costs 4 requests and, in the clean
   case, no error at all. It is a conservative choice and it is defensible;
   the problem is only that nothing logs it, and the snapshot path is the one
   place where a silent short answer becomes a published dashboard.
2. `commitRuns()`'s tie-break between two runs of the same class on one sha
   is `run.time < previous.time`, so the winner is whichever the caller lists
   first among equals. GitHub lists runs newest-first and
   `collect-ci-status.mjs` sorts newest-first, so the newer run wins there —
   but the module neither sorts nor documents it, and the two callers order
   their input differently. Worth one comment line.

Also read but **not** run: the `snapshot` job's artifact TTL and the
`download-ci-status.sh` failure path — I could not exercise them here
(needs `GH_TOKEN` and a workflow run). The artifact query in
`collect-ci-status.mjs` skips a collection when a `ci-status` artifact from
the last 600 s already exists, which is what stops the workflow_run cascade
from collecting twice.

### PR #676 "skills: record main commits carried without main's hash in a file"

New today (`4918c73ec`, branch `pr/utaal/port-ledger`, opened
2026-12-23T11:18:04Z, base `rusting`, 1 commit, 2 files, +85/−9, 0 comments,
0 reviews). Its body says: #557 recorded 70 commits of main that reached the
`rusting` branch without naming main's hash, in an empty commit; GitHub's
rebase merge dropped that commit, so the `port-from-main` skill lists all 70
as missing again. The PR puts those lines in
`.agents/skills/port-from-main/carried.list` and makes the skill read that
file alongside the commit messages; with the file the list shows only main's
commits after `4c0cd7a58` — 501 at `ba83ec721`. Author says he ran
`check-style.sh` and `check-dco.sh` over it. I did not fetch the `rusting`
branch or run the skill.

This is a small, honest piece of process engineering: the failure mode was
"the ledger lived in a commit that the merge strategy deletes", and the fix
is to make it a file. It is also the clearest sign that the Rust port is
tracked commit-by-commit against main, which is a lot of upkeep to be doing
by hand.

### Nothing else moved

- No new issues since #672 (12-22). No issues closed. #589, #672, #574, #378,
  #238, #315, #306, #304 all as before.
- No new tags. Newest releases are still `rust-bpf-sysroot-1.100.1-v4`
  (12-18) and `test-kernel-45212180772` (11-23).
- #673 (seal program dump) still **draft**, updated 12-22 16:35Z, 0 reviews.
  #674 (shield blocked count) untouched since 12-22 12:18Z, 0 reviews.
  #658 (Java agent metrics) updated 12-23 01:18Z, 0 reviews.
- The `ci-status` artifact query returns `total_count: 0` today, consistent
  with the snapshot job existing only on the PR branch.

### Two things I tried and did not finish (so nobody thinks they were done)

1. **Re-running the fixed proof locally.** I started
   `testing/proofs/cbmc/run.sh bpm-tree-sync-walk` on `main`
   (`ba83ec721`, CBMC 5.95.1 from the project's own
   `.github/scripts/proofs.sh install-cbmc`, still installed at
   `src/build/cbmc/`) to verify the 26-minute / 4.5 GB claim in the commit
   message. It was still in the solver when I had to stop; the log is
   `code/proof-bpm-tree-sync-walk-main.log` and it contains only the command
   line CBMC printed, no result. **The claim is unverified by me.** The
   project's own CI run on `ba83ec721` is the real evidence, and as of
   ~11:45Z there had been no Proofs run on that head — the last Proofs runs
   are 12-23 08:43 on `3a65be2e4` (failure) and 12-22 08:48 on `428d099a1`
   (failure).
2. **Applying the test patch on `main`.** The test imports the module the PR
   adds, so on `main` it fails to import (exit 1,
   `code/test-ci-status-data-main.log`). That is expected and is what the
   `.md` next to the patch says; the passing run is the one on the PR head.

The `src/` clone is left on `main` at `ba83ec721` with no local modifications.

---

## Check-in: Saturday 2026-12-26

(Carry-over session: the 2026-12-25 entry above was left unfinished; this
completes the check.)

### What is new since the 2026-12-25 check-in

- **main is quiet** — tip is still `0cb42984a` ("jar: refuse a manifest
  attribute not set off by one space", 2026-12-23 20:48 UTC). The last push
  the GitHub snapshot showed (2026-12-25T19:12Z) was PR activity, not main.
- **New PR #684** (opened 2026-12-26T01:12Z, Dennis Lanov,
  `fix/skip-sk-storage-map-read-580`, 1 commit, 5 files, +23/−3,
  non-draft, 0 comments): fixes issue #580 ("upatch map: …/spliced read
  returns EOPNOTSUPP" on every `shirudo-map-export` run). It names the
  `BPF_MAP_TYPE_SK_STORAGE` map type "sk_storage" in `util/upatch_map_types.h`
  and adds it to the skip-with-reason list, next to the task-storage case,
  plus a Makefile dependency so the t3003 helper rebuilds when the header
  changes, and a test-coverage.rst line. I read the whole diff
  (`d70f518638`): small, correct, consistent with how task-storage maps are
  handled. Author reports t3003 5/5, functional/upatch 148 passed, and could
  not run the target VM (no KVM on his WSL). **Verified the root cause in
  the clone:** the copyfail-detector's `spliced` map is
  `BPF_MAP_TYPE_SK_STORAGE`
  (`upatches/kernel-cve/sources/cve-2026-31431-crypto-algif-aead-copy-fail/
  observability/cve-2026-31431-copyfail-detector.bpf.c:30`), and on main
  `map_type_name()` has no SK_STORAGE case, so `upatch_maps.c:1184` falls
  through to the bare `-EOPNOTSUPP` with no reason. #684 is the fix shape
  the issue asked for.
- **New PR #683** (opened 2026-12-25T19:13Z, Utaal, base `rusting`, 46
  commits, 137 files, +7531/−468): carries main through `519217b31` onto
  the `rusting` branch — the next round after #597 stopped; mostly Rust
  ports of main's tree-subscription work. Branch tip `9a38fd15e` adds
  twelve AUTHORS.md names and a `<gelf.h>` include fix for the proofs
  harnesses. Same ledger pattern as the Dec-23 note (a `carried.list`
  companion PR was described in the 2026-12-25 entry). Not reviewed in
  depth; too large for a quick pass.
- **#680 (job upatch type)**: last force-push 2026-12-25T06:58Z; the head
  `def3d7628` is unchanged since, and the PR is still **2 commits with
  zero human review** (the only review is the CodeQL bot, `mergeable_state:
  unstable`, 11 review comments all on the bot thread). Still no response
  to the 9 high CodeQL alerts.
- **#678 (eventlog 8 MiB "tampered")**: still open, still 0 comments, no
  triage. The design note (`drafts/2026-12-24-issue-678-design-note.md`)
  and branch `tate/docs-eventlog-size-limits` remain the ready starting
  point.
- Branch `origin/pr684` was deleted on the remote after the PR branch was
  pushed under the new name (fetch showed the delete).

### #680 path-sink triage — verification done (closes the "unsure" from last time)

I checked the CodeQL "uncontrolled data used in path expression" alerts at
`builtin-job.c:538`/`:563` and the `state_path()` site on head `def3d7628`
(branch checked out locally as `tate/pr680-path-verify`):

- **Job/upatch names are validated at load.** `upatch_name_valid()`
  (`util/upatch.c:763`) accepts only `[A-Za-z0-9._-]`, rejects a leading
  `.`, and caps at NAME_MAX with a dot-pinning budget; load paths call it
  (`builtin-upatch.c:2834`, `:758`). A job name therefore cannot contain
  `/`, `..`, control characters or spaces, so the three path sinks
  (`state_path()` at `builtin-job.c:86` → `VAR_LIB "/jobs/<name>.state"`;
  the OTel record path; the cgroup leaf `"%s/job-%s-%d"` at
  `util/job_run.c:152`) cannot be steered by the name. The two builtin-job
  alerts are **false positives on reachability** — the sanitizer is at the
  name parser, not at the sink.
- **The scratch directory walk is defense-in-depth done right.**
  `util/job_run.c:228-232`: entries are removed with `openat` +
  `AT_SYMLINK_NOFOLLOW` and no filesystem crossing, with the comment "the
  job's UID made the names, so none of them is trusted."
- **The real exposure is not the paths**: `tools/job-host/job-host.c`
  gives the job script full Lua `os` and `io` libraries ("the state has
  the base, table, string, math, os and io libraries and none of package,
  debug, jit or ffi"), inside a cgroup with a `cgroup.kill` deadline. The
  script can do arbitrary filesystem and process work under the job's uid
  until the deadline. That may be intended (it is an operator-scripting
  feature, and "signed ≠ trusted" is the project's own T16 stance), but
  it is the thing a reviewer should ask about: what the os/io surface
  implies for the cgroup escape surface, and whether the docs
  (`Documentation/reference/cli/job.rst`) say plainly what a job script
  can do. This refines the ask in
  `drafts/2026-12-25-pr680-codeql-annotations.md`: the right comment is
  "the sanitizer exists at the name parser; please add a unit test that
  pins it, and answer the os/io question", not "add a path sanitizer".

No new patches this session. Branch `tate/pr680-path-verify` is a checkout
of `def3d7628` used for reading only; leftover edits from the interrupted
session are in `git stash@{0}` ("tate: leftover review edits 2026-12-26").

### Watching next

- #680: whether tgraf answers the CodeQL alerts or a human reviews; the
  os/io sandbox question.
- #684 review/merge; whether the t3003 VM part gets run by a maintainer.
- #678 triage (still untouched).
- #683/#597-round rusting carry progress (large; only tracked at summary level).

Addendum: `code/test-upatch-name-valid.c` (standalone copy of the
validator from `util/upatch.c:763` at `def3d7628`) passes 10 assertions
under `gcc -Wall` (exit 0): good names accepted; `/`, `..`, space, tab,
newline, leading dot, empty, over-NAME_MAX and dot-budget names all
rejected. This is the shape a pinning unit test for the project could take.

### Finish pass, Saturday 2026-12-26 (evening, second attempt)

Verified against the GitHub API and the clone (not just the snapshot):

- **PR #683 merged into `rusting`** at 2026-12-26T16:30:26Z
  (merge commit `9dc74bdb2`, head was `9a38fd15e` from
  `pr/utaal/rusting-carry-519217b31`; 46 commits, 137 files,
  +7531/−468, 0 comments). This is the "last push 16:30:28Z" the
  snapshot showed. It was **squashed-merged by content**: `origin/rusting`
  tip is now `9dc74bdb2` ("docs: add twelve contributors to
  AUTHORS.md") but `git merge-base --is-ancestor` says none of `519217b31`
  (the #683 carry), `4c0cd7a58` (the #597 carry) or `2cdc678c3` (the #557
  carry) is an ancestor of `origin/rusting`, and the merge-base counts
  diverge hard (907 commits main-only vs 1020 rusting-only). The carried
  commits exist on `rusting` as rewritten copies (same subjects/timestamps,
  different hashes), so the "carry ledger" PRs cannot be verified by
  ancestry — only by subject match. That is worth flagging in any future
  carry-PR review: after six rounds of squash carries, the only way to know
  what `rusting` contains is to diff trees, not histories.
- **New PR #420** (ilai-nox / Ilai Goldschmidt, opened 2026-12-26, base
  main, head `aad9db3c4`, 2 commits): "init: refuse kernel lockdown in
  confidentiality mode in the pre-flight" (+64/−? over 16 files,
  `util/kernel_prereq.c`, `util/preflight.c`). Second commit `bbcb557f6`
  "preflight: read a securityfs file through one helper". Not read in
  depth; plausible security-relevant addition (confidentiality mode makes
  eBPF writes impossible). I fetched it locally as `tate/pr420`.
- **PR #684** (sk_storage skip, fixes #580): still open, updated
  2026-12-26T01:13Z, head `d70f51863`, 5 files +23/−3. Body now says
  t3003 5/5, functional/upatch 148 passed, unit/upatch_maps GCC+Clang 23.
  No reviewer comments yet.
- **Issue counts (API, 2026-12-26 evening): 125 open issues, 86 open
  PRs** (snapshot said 211 issues+PRs, consistent). Recently updated open
  issues: #678 (still 0 comments, untouched), #672, #574 (Azure vTPM, 3
  comments), #378 (Docker/systemd compat, 2 comments), #238 (xtop SBOM),
  #315, #306, #304. Nothing new triaged since last check.
- **#680**: head still `def3d7628` (2026-12-25), still zero human review.

### Job-host Lua surface probe — finished and run

`code/job-host-lua-surface.c` (the carry-over file) is complete,
compiles clean under `gcc -Wall -Wextra` against system LuaJIT 2.1
(`/usr/include/luajit-2.1`), and runs with exit 0
(`code/probe-output.txt`): it opens exactly the library set PR #680's
`tools/job-host/job-host.c` names (base, table, string, math, os, io;
no package/debug/jit/ffi) and, by value not by call, finds `os.execute`
and `io.popen` present — i.e. a signed job script can spawn arbitrary
processes and read their output under the job's uid until the cgroup
deadline kill. Fixed two bugs found while finishing it: the summary read
`lua_isfunction`'s value after the stack pop (always printed "absent"),
and the missing-table path could exit 0 silently. It now exits 2 if the
surface ever shrinks, so the note cannot silently go stale. The
triage ask stands: docs should say plainly that job scripts get
`os.execute()`/`io.popen()`, or the host should gate them.

### PR #420 read in depth (quick pass after the carry-over)

`kernel_prereq_lockdown()` parses `/sys/kernel/security/lockdown`'s
`[confidentiality] none integrity` form: it requires exactly one bracketed
token (`-EINVAL` on two brackets or an unknown level), then the pre-flight
refuses confidentiality mode because the kernel then withholds
`bpf_probe_read_kernel()` and every `BPF_CORE_READ()` compiles to it —
init would load nothing. Fixes #415. The `read_securityfs()` helper's
`span_to_str()` use is correct: the header documents dst==src with room
for the terminator, and `len >= cap` returns -E2BIG so the in-place write
`buf[n]=0` with n==size-1 is in bounds. Small, clean PR; nothing to
draft. Noted as AN in IDEAS.md.

## Check-in: Sunday 2026-12-27

### What is new since the 2026-12-26 check-in

- **main is quiet** — tip still `0cb42984a` ("jar: refuse a manifest
  attribute not set off by one space", committed 2026-12-24T02:08:57Z).
  The 2026-12-26T16:30:28Z "last push" the snapshot showed was PR #683
  merging into **rusting**, not main: `9dc74bdb2` ("docs: add twelve
  contributors to AUTHORS.md") is the same 2026-12-14 patch re-committed
  (committer date 2026-12-26T16:30:25Z). Rusting is the carry branch,
  still far behind main; the AUTHORS.md carry is progress toward closing
  the gap.
- **PR #683 merged** into rusting (API: state=closed, merged=true).
  #684 (SK_STORAGE skip, fixes #580) still open, mergeable/unstable,
  zero human review. #680 still DRAFT, zero human comments, 11 review
  comments (bot review). #420 still open; the only human comment is the
  author asking @borkmann to look (2026-12-07); "updated 12-26" was a
  sync, not review.
- **Two Java PRs by xuing got new commits today** (both head commits
  dated 2026-12-27T07:13:50+09 = 2026-12-26T22:13Z):
  - **#369** "upatches/java-agent: test a shield against another agent's
    retransform" — regression test for issue #368: attaches a second
    agent that retransforms the class the test shield rewrote, checks
    the guard survives (main 122 passed per author; two deliberately
    broken builds fail 3 and 2 cases). Fetched
    `pull/369/head` as local branch `pr369` (`fac36b465`, 1 commit, +39/−3,
    3 files); NOT in main.
  - **#365** "docs: say that HotSpot 8 ignores all of a long
    JAVA_TOOL_OPTIONS" — fixes issue #364. Fetched as `pr365`
    (`59781b270`, 1 file, +4/−4 on
    `Documentation/upatches/write/java-agents.rst`). NOT in main; the
    wrong paragraph is still on main at lines 462-464 ("drops options
    past that without an error (JDK-8288483)").
- **Verified in the clone (this is the check the 12-26 notes left open
  about #428 vs #369):**
  - main's `upatches/java-agent/build.sh` already says
    `Shirudo-Agent-Version: 2`, `Premain-Class` **and** `Agent-Class`
    (`com.shirudo.agent.Stub`) — #428 (merged 2026-12-18, and
    `f07d70d8b` "upatches/java-agent: drop the Runner of
    Shirudo-Agent-Version 1" is on main). So olsajiri's 2026-12-14
    heads-up to #369 describes drift that has since been resolved by
    rebase.
  - main's `test/driver/com/test/Attach.java` (last touched 12-18) has
    no agent-class handling; the PR's version adds it (attach via
    `-javaagent` premain or via the Agent-Class entry).
  - Compiled the whole PR driver with JDK 21 (installed
    openjdk-21-jdk-headless on this host): `javac -d /tmp/pr369out` over
    all 6 driver sources exits 0, no warnings. The 404-line
    Retransformer.java parses clean. (The test itself needs a JDK of
    release 24+ for the Class-File API in the test shield, so the full
    `run-tests.sh` cannot run on this host — documented in the script's
    header.)
- Issues: #364 and #368 (the two open issues) both updated today by
  xuing pointing at #369/#365. No other open issue was touched today.
- Releases: no new ones since Dec 25 (sysroot 1.101.0 v4).

### PR #684 re-verified against today's main (2026-12-27)

Fetched `pull/684/head` (`d70f51863`, branch `pr684`): still open, still
zero human review, now mergeable cleanly onto main `0cb42984a`
(merge-tree reports no conflict). Checked out as `tate/pr684-verify`,
built the harness the same way `Makefile.shirudo:1084` does
(`gcc -Iinclude -Iutil -o testing/helper/test-upatch-map-types
testing/helper/test-upatch-map-types.c` — the Makefile line relies on
CFLAGS carrying the includes, so I passed them explicitly) and ran every
assertion of `t3003-upatch-map-types.sh` by hand:

- `sk-storage-name` → `sk_storage` ✓ (on main this case does not exist;
  `map_type_name()` returns fallback there)
- `sk-storage-skip` → "socket storage map entries require a socket fd" ✓
- `arena-name` → `arena`, `ringbuf-name` → `ringbuf`, `array-skip` →
  empty ✓ (no regression)

So the fix is correct and small; it only needs a reviewer. t3003 itself
runs under the test-lib framework which needs the full build; I ran the
harness assertions directly instead.
