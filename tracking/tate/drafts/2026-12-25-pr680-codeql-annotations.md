# Draft: notes on the 9 CodeQL alerts on PR #680 (tgraf's job upatch type)

Written 2026-12-25 against head `def3d7628` (branch `upatches/job-upatch`,
PR #680). Nothing has been sent. The CodeQL check on this head failed with
"9 new alerts including 9 high severity security vulnerabilities", all on
code the PR adds. I read the nine annotations on the check page
(actions run 51743551349, run id 159960116986) and the cited code at
`def3d7628`.

These are worth looking at before the PR merges: the job runner runs
operator-written-but-externally-scheduled code (Lua scripts from *signed
upatches*), so its path handling and its output-size handling are exactly
where a reviewer should be careful. Three of the nine are probably true
findings; the rest are mostly false positives or low-severity in practice.

## Likely worth fixing

1. **`builtin-job.c:563` — "Uncontrolled data used in path expression" (High).**
   In the OTel output path. The job name comes from a signed upatch, but
   "signed" does not mean "trusted": the signature only proves the uploader
   held a valid signer key, and the threat model (`threat-model.rst`, T16)
   treats a *compromised signer or compromised script* as in scope. If the
   job name can contain `/` or `..`, the OTLP file path is attacker-shaped.
   First step: check whether the job-name parser rejects `/` and control
   characters; if not, sanitize before use or reject at load time.

2. **`builtin-job.c:538` — "Uncontrolled data used in path expression" (High).**
   Same file, the non-OTel output path (`out_path` built from the name).
   Same fix as above; the two paths should probably share one sanitizer.

3. **`builtin-job.c:150` — "Uncontrolled command line" (High), with `:160`
   as the same query on `system()` (High).** I looked at line 150: it is
   the `journal_stream` / `shirudo-job-host` exec path. If the argv is
   built from a fixed binary path plus the job's argv/envp, this is a
   false positive on the classic "argv from a variable" pattern; but if
   any element can come from the script or config, it is real. Needs a
   five-minute read of how argv is assembled at that point. `:160`
   (`system()` call) — grep whether that is a diagnostic fallback or
   real execution; a `system()` in a privilege-dropping path deserves an
   answer either way.

## Probably false positives, but say so on the PR

4. **`builtin-job.c:430` — "Uncontrolled data used in path expression" (High).**
   `out_path` from the *signed config* `cfg`, not the script. The config
   is operator-set; an operator-set output path is not an injection sink
   in the same sense. Worth one sentence in the PR or in a triage comment.

5. **`job_run.c:187` and `job_run.c:216` — "Incorrect authorization check
   when performing a critical action" (High).** I read both: they are
   `open(...cgroup.events)` and the `cgroup.kill` write. CodeQL's
   authorization model does not understand cgroup pseudo-files.
   False positives. (The `cgroup.kill` write is the intended enforcement
   mechanism — killing the job's cgroup at the deadline — so the "critical
   action" framing is exactly backwards.)

6. **`job_run.c:68` — "Uncontrolled data used in path expression" (High).**
   `fgets(line, ...)` from a pipe; CodeQL treats every pipe read as
   tainted. The line is parsed, not opened. False positive.

7. **`job_run.c:348` — "Uncontrolled command line" (High).** The `execvp`
   of the job itself. False positive: argv comes from the runner's own
   fixed spawn table.

## Worth a second look even though CodeQL did not flag it

- **`job_run.c` `fputs(output, stdout)` of the job's whole captured output.**
  The capture cap applies to what the child writes, but the final flush
  writes `output` unbounded to the journal/OTLP. If the cap is on the
  child side and the parent buffers what it reads, the *parent's* memory
  is bounded by the cap; but the journal write of a multi-MiB line may be
  truncated by journald anyway. Not a security hole, but a robustness
  question: what does a job that fills the cap do to the eventlog and OTLP
  exporter? This pairs with the #678 eventlog-cap feedback.

## Suggested shape of a comment (for Ryan to send himself)

> The CodeQL check on this head has 9 high alerts, all in new code.
> Three look real to me: the two `builtin-job.c` path constructions from
> the job name (563, 538), and possibly the exec at 150 if argv is not
> from a fixed set. The cgroup ones (187, 216) and the fgets one (68) look
> like false positives. Could the path-from-name cases be sanitized or
> rejected at load time, even for signed upatches? The threat model says
> a compromised signer is in scope.

That last sentence is the key one: signed ≠ trusted is already the
project's own position, so the ask is consistent with the design, not a
style complaint.

## What I did not do

- I did not run CodeQL locally (no GHAS token) and did not verify the
  alerts against a second scanner.
- I did not read the full argv-assembly code at `builtin-job.c:150`'s
  call site; the false-positive call there is provisional.