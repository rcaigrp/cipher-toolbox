# What `docs-eventlog-size-limits.patch` fixes

Answers issue **#678** — "status: an eventlog past 8 MiB is reported as
tampered, with no earlier warning"
(https://github.com/shirudo-dev/shirudo/issues/678).

This patch is **docs only**. It does not change what `status` reports. It
records, where a reader would look for them, two numbers that decide when
the eventlog can be read again:

| number | where | what happens when the eventlog passes it |
|---|---|---|
| `JSON_MAX_BYTES`, 8 MiB | `util/json.h:17` | every read of the eventlog is refused with `-EFBIG` (`util/io.c:194`, `read_whole()`), which reaches `status` as `match = -1` (`chain_matches_eventlog()` → `t->match`, `builtin-status.c:1812`) |
| `eventlog.max_bytes`, config, default `0` | `Documentation/reference/configuration.rst:169`, `:238` | `upatch load`/`unload` and the register binding of `init` refuse with `eventlog_full`; nothing about `status` changes |

Why that is worth writing down: on a long-lived host the eventlog only
grows, and the first symptom of passing 8 MiB is that `shirudo status`
starts reporting a verdict an operator reads as an incident, with nothing
on the page saying a limit exists. The reporter of #678 hit exactly that.

## How I checked it

- Read the code that sets the behaviour, at `origin/main` = `0cb42984a`:
  `util/json.h:17` (`#define JSON_MAX_BYTES (8u * 1024u * 1024u)`),
  `util/io.c:185-195` (`read_whole()` returns `-EFBIG` when
  `st.st_size > max`), `util/eventlog.c:129` (`read_file(path,
  JSON_MAX_BYTES, …)`), `builtin-status.c:1812` (`t->match =
  chain_matches_eventlog(t)`), `util/conditions.c:182-195` (`cm_seen == 0`
  is the WARN branch, "chain present, replay not evaluated"),
  `util/conditions.c:320` (`tampered` needs `cm_seen && !chain_matches`).
- `make -C Documentation html` is not runnable here (no Sphinx in this
  container), so I checked the RST with `docutils`' parser only for
  structural errors, and by hand for cross-references: both `:doc:`
  targets used exist, and the list-table column counts match the
  `:widths:` rows they sit in.
- I did **not** build or run shirudo; this container cannot load kernel or
  eBPF programs, and none of this patch touches code.

## What I left out on purpose

- A change to `status`' own reporting. Whether an unreadable eventlog
  should read `degraded` with a named reason, or stay a WARN with a bigger
  detail, is the maintainers' call, and my read of `util/conditions.c`
  says the code already has that state (`cm_seen == 0`) — the WARN branch
  exists at line 190. My draft note for the issue
  (`drafts/2026-12-24-issue-678-design-note.md`) lays that out.
- A warning in the eventlog writer. `Documentation/reference/configuration.rst:238`
  says the writer refuses at `eventlog.max_bytes`, so on a host that set
  it the operator is told before the log passes 8 MiB; on a host that left
  it at the default `0` nobody is told. That is a feature request, not a
  docs fix, and it belongs in the issue thread rather than in a patch.