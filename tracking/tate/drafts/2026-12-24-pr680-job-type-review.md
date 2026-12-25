# Draft: review notes on PR #680 "upatch: add a job type, a signed Lua script run from a systemd timer"

Written 2026-12-24 against head `a14c08457` (branch `upatches/job-upatch`,
author `tgraf`). Nothing has been sent. The PR is titled `DRAFT:` but GitHub
reports `"draft": false`, so it is a normal open pull request with a name
that says otherwise; these notes are for Ryan to send himself if the PR
is ever marked ready or if a maintainer asks for outside eyes.

What I actually read: the PR description, the file list (62 files,
+3149/−128), `tools/job-host/job-host.c`, the spawn and privilege-drop
part of `util/job_run.c`, `systemd/shirudo-job.service.in` and
`systemd/shirudo-job.timer`, the `Documentation/reference/cli/job.rst`
page, the new T16 entry in `Documentation/security/threat-model.rst`,
the eventlog and test-coverage doc diffs, and the CI runs on the branch.
I did **not** read all of `util/job_run.c` (587 lines), `builtin-job.c`
(670) or `util/config.c`, and I could not run any of it: the job runner
needs a target with a signed config and a test kernel, which this
container cannot boot.

## What is good, and worth saying out loud

**The privilege drop is written carefully.** In `job_child()`
(`util/job_run.c`): descriptors are `dup3`'d to 1/2/3, everything above
3 is closed with `close_range(4, ~0U, 0)`, then `chdir` to a temporary
work directory, `setgroups(0)`, `setresgid`, `setresuid`, `PR_SET_NO_NEW_PRIVS`,
`PR_CAPBSET_DROP` over every capability followed by a `capset` that
empties both words, `umask(0077)`, and only then `execve`. Every failed
step is `_exit(126)`, so a half-dropped child never execs. The script
arrives as an open fd (fd 3) rather than a path the child could open,
which removes the load-and-check-then-something-else race on the archive.

**The failure mode is honest and specific.** The PR body names what was
not run: OTLP delivery, the memory and pids limits (the test kernel has
neither controller), functional test t3115, `make tests`, and most CBMC
proofs. That is a much better statement than "CI is green", and it tells
a reviewer exactly where the risk sits.

**The threat-model entry T16 does the right thing**: it names the
adversary (root who can add, edit or re-aim a job), what is checked
(signature over the spec, script and type against the sealed `.bpf`
keyring keys; re-verified before each run), and — importantly — that
nothing is measured at run time, so what a job did reaches a verifier
only over OTLP that the node itself sends. Stating that limit plainly is
better than leaving it implicit.

## Three things I would raise

### 1. The invariant in `AGENTS.md` is now out of date, and the exception is only recorded in a PR body

`AGENTS.md` lists this under "Invariants that are easy to break":

> **No target subprocesses, no daemons.** … Operator commands dispatch
> to the separate `shirudo-build` helper. … Do not add a target
> shell-out or a custom userspace verity hash-tree implementation.

The PR body says: "The job runner starts processes on the target, which
the 'no target subprocesses' invariant in AGENTS.md rules out; this is a
deliberate exception." But the PR touches `AGENTS.md` zero times
(`git diff 0cb42984a..pr680 -- AGENTS.md` is empty), and the invariant
appears nowhere in `Documentation/` — it lives only in a file aimed at
agents and contributors. So the one place a future contributor is told
"this is not allowed" still says it is not allowed, and the one place
the exception is written down is a pull request description that
disappears on merge.

This matters more than a documentation nit: `job-host` is the first
thing in this repo that executes a payload the signature gate did not
compile, so it is exactly the case where the next contributor needs the
rule *and* its exception in front of them. Suggested fix: amend the
invariant bullet to name the job runner as the one sanctioned
subprocess, say what limits it runs under (temporary cgroup, dropped
capabilities, `NO_NEW_PRIVS`, configured uid, timeout), and keep the
"Do not add a target shell-out" sentence for the core binary.

### 2. A job child inherits the shields, and nothing says so

The runtime's job is to keep eBPF shields attached, and the job unit is a
service on the same node:

```
systemd/shirudo-job.service.in
  ConditionPathExists=/run/shirudo/bpffs/lsm_link
  ExecStart=/run/shirudo/runtime/usr/bin/shirudo job run
```

`Documentation/reference/cli/job.rst` does not mention shields, BPF or
LSM anywhere, and neither does T16. Two consequences a reader cannot see
from the docs:

- A job that a shield would block simply fails, and the failure is
  reported over OTLP that the node sends (per T16), so the operator may
  see "job failed" with no hint that a shield did it.
- A signed Lua script is code execution the shields were not written to
  consider. Whether that is in scope for shields like the SQL-injection
  or app-sandbox ones is a design question the docs should answer, not
  leave open.

One or two sentences in `job.rst` — "jobs run under whatever shields the
node has; a blocked call fails the job" — would close the gap. If the
intent is that jobs run *outside* shield coverage, that is a much
stronger claim and needs its own statement.

### 3. The new dependency is not in the invariant list either

`shirudo-job-host` links LuaJIT (`Makefile.shirudo`: `$(CC) $(CFLAGS) -o
$@ $< $(LDFLAGS) $(LUAJIT_LIBS)`), and LuaJIT is already in the repo for
the Lua decoders, so this is not a new package. What is new is that a
script interpreter now runs *signed third-party* input on targets rather
than only shirudo's own decoders. T16 covers signature verification; it
does not say whether a LuaJIT CVE is in or out of scope for this
component. Since `job-host` is explicitly "not part of the authenticated
runtime" and gives "the process no authority after the exec", a sentence
saying that a LuaJIT memory-safety bug is bounded by the cgroup, the
dropped capabilities and `NO_NEW_PRIVS` would let a reader size the risk
themselves.

## CI state on the branch at `a14c08457` (2026-12-24 21:20Z)

| Workflow | Result |
|---|---|
| Build — `gcc`, `clang`, `arm64`, `bpf-next BTF`, `Build packages`, `Build every commit` | success |
| CI suite, Documentation, CodeQL, Sanitizers, DCO | success |
| Build — `scan-build` | **failure** (step "Build under clang's static analyzer") |
| Lint — `Coccinelle` | **failure** (step "Check the tree against the Coccinelle rules"); SPDX, checkpatch, sparse, unused, ShellCheck pass |

Two red jobs on a branch that also needs a review, so the first thing
this PR needs is not a reviewer but a green build. I have not read the
logs (they are run logs, not tree contents) and cannot tell whether
these are real findings in the new code or the scanner hitting the new
Lua code; that is the author's call, not mine.

## Where the tests are

The PR adds `testing/unit/config.c` and edits `testing/unit/{chain,eventlog,measured,upatch}.c`,
and `test-coverage.rst` goes from "49 of the modules in `util/`" to "50"
by adding `config`. It extends one CBMC model, `upatch-header.c`, for the
job payload. It adds **no** `testing/end2end/` or `testing/functional/`
test (`git diff --name-only 0cb42984a..pr680 -- testing/` lists only
unit tests, the CBMC model, and `testing/vm/` config plumbing), which
matches the PR body's "Not run: … the functional test t3115, a full
`make tests`". `t3115` does exist on the branch: `testing/functional/upatch/t3115-af-alg-block.sh`, an existing functional test for the CVE-2026-31431 mitigation, which the PR does not touch. So "not run: the functional test t3115" is one named test, and the PR adds no test of its own in `testing/functional/` or `testing/end2end/`. For a feature that executes scripts on targets, that is the gap I would ask about first.