# `eventlog_readable()`: the one number every eventlog reader agrees on

Status: draft for the issue #678 thread, Ryan's to post if he wants in.
Read at `origin/main` = `0cb42984a` (2026-12-24). Not sent by me.

## The problem in one sentence

The eventlog has two size limits that mean different things, and
`shirudo status` is the only reader that treats "the file is too big to
read" as anything other than a read failure it drops on the floor.

| limit | where | who enforces it | what it means when passed |
|---|---|---|---|
| `JSON_MAX_BYTES`, 8 MiB | `util/json.h:16-17` | `read_whole()` (`util/io.c:194`), so `read_file(path, JSON_MAX_BYTES, …)` returns `-EFBIG` for every caller | the log **cannot be read at all** by any whole-file reader |
| `eventlog.max_bytes`, default `0` | config image, `Documentation/reference/configuration.rst:169`, `:238` | `upatch load`/`unload` and the register binding of `init`, which refuse with `eventlog_full` | the log is **full**: nothing more may be appended |

The second is the one that warns an operator, and it is off by default.
The first is the one that changes what `status` can say, and it is not
configurable and not documented as a status input.

## What `status` does today, with the code

`chain_matches_eventlog()` (`builtin-status.c:1778-1791`) is:

```c
	if (t->chain_rc)
		return -1;
	return t->cst.anchored && !t->cst.rebound &&
	       eventlog_replay(replay) == 0 &&
	       !memneq_explicit(t->cst.value, replay, sizeof(replay));
```

An oversized log makes `walk_boot()` → `read_file()` return `-EFBIG`, the
`&&` chain yields `0`, and `t->match` becomes `0` — the same value it
takes when the replay genuinely differs from the live register. The caller
turns that into:

```c
		.chain_matches		= t->match == 1,
		.cm_seen		= t->match >= 0,
```

so `cm_seen == 1` and `chain_matches == 0`, and
`util/conditions.c:320` says:

```c
	if ((in->cm_seen && !in->chain_matches) || …)
		return "tampered";
```

That is the report in #678: a log that grew past 8 MiB is announced as
tampering, in the page an operator is told to treat as an incident
(`Documentation/operate/troubleshoot/incident-tampered.rst`), with no
mention of a size limit anywhere on the page.

## The distinction already exists one layer down

`chain_matches_eventlog()`'s return is `-1/0/1` (`struct status_tpm`'s
comment at `builtin-status.c:1375`: "-1 unknown, 0 mismatch, 1 match"), and
the conditions block already carries three states through `cm_seen`. What
`util/conditions.c:186-195` does with the third is a WARN whose detail is
"chain present, replay not evaluated", and `:320` does not fire for it. So
the honest verdict for an oversized log is already representable — it is
just never produced, because the `-EFBIG` is flattened to `0` one function
earlier.

The same flattening costs two smaller things:

- `status --json` prints `"chain_matches_eventlog": false` and
  `"eventlog": {"present": true, "entries": N, "bytes": B}` (`:2200`,
  `:2203-2205`), which reads as a positive claim of a mismatch. `bytes` is
  the one field that would tell an operator why, and nothing links the two.
- `count_eventlog()` (`:124-150`) streams the file in 64 KiB chunks and so
  succeeds on a file the readers refuse; `present` is `true` while
  `chain_matches_eventlog` is `false`. Both are true; together they are
  confusing without a word.

## What I would change (a sketch, not a patch)

Keep it to the verdict path, so that "the log is too big to read" and "the
log is malformed" are one thing to a reader and two things to a machine.

1. `builtin-status.c`: separate the two cases where the replay cannot be
   evaluated, and return `-1` for both instead of `0`:

   ```c
   /* A log that cannot be read is not a log that disagrees. */
   static int eventlog_replay_status(void)
   {
       	int ret = eventlog_replay_re();   /* see 2 */

       	return ret == -EFBIG || ret == -EINVAL ? -1 : ret;
   }
   ```

   and use it in `chain_matches_eventlog()` so that `t->match` stays `-1`
   for an oversized log. `cm_seen` then reads `0`, and
   `util/conditions.c:190` prints its WARN.

2. Keep the reason in the caller; no change to `util/eventlog.c` is needed.
   `eventlog_replay()` already returns what `walk_boot()` → `read_log()`
   returned, and `read_log()` returns `-EFBIG` from two places
   (`util/eventlog.c:146` for the base file, `:172` for base + pending),
   so the value is already there — `chain_matches_eventlog()` throws it
   away by testing `== 0`. The smallest change is for it to keep the value:

   ```c
   	int ret = eventlog_replay(replay);

   	if (ret == -EFBIG)
   		return -1;	/* the log cannot be read, so it is not a mismatch */
   	return t->cst.anchored && !t->cst.rebound && !ret &&
   	       !memneq_explicit(t->cst.value, replay, sizeof(replay));
   ```

   Everything else keeps today's meaning: `-EINVAL` (a malformed line)
   still reads as a mismatch, which is the conservative choice and the one
   the comment above the function already claims.

3. `util/conditions.c`: give the WARN its reason instead of "replay not
   evaluated". The struct already carries `chain_seen`; one more field,
   `chain_reason` (`0` none, `1` too big), and `:190` can say

       	"eventlog is past the 8 MiB a whole-file read takes; it is
       	 not compared with the register"

   which is the sentence an operator needs, and it needs no new verdict.

4. `Documentation/reference/failure-categories.rst` and
   `operate/troubleshoot/incident-tampered.rst`: name the 8 MiB read limit
   next to `eventlog.max_bytes`, and say which one changes the verdict.

Steps 1-3 are the behaviour; 4 is the docs. I would not add a verdict of
its own: `degraded` already covers "we cannot check this", and inventing a
fourth state for the eventlog would make every caller of `status_verdict()`
handle one more string.

## Why this is not a panic

`--check` exits 1 only on `tampered` (`builtin-status.c:2696`), so today an
oversized log fails a health check that is reporting a problem the target
does not have — and, on the way, trains the operator to ignore the exit
code. That is the argument for the fix, not the severity of a bug: nothing
is corrupted, and the WARN branch that would say the honest thing already
exists.

## What I could not check here

This container cannot load kernel or eBPF programs and I have no TPM, so I
ran nothing. Every claim above is from reading `builtin-status.c`,
`util/eventlog.c`, `util/io.c`, `util/conditions.c` and
`util/json.h` at `0cb42984a`. The 8 MiB number and the `-EFBIG` are the
reporter's and mine from the source, not a measurement.