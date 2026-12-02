# Design note: explicit E2BIG reporting in upatch load (for issue #400)

Issue: https://github.com/shirudo-dev/shirudo/issues/400 (dantrapp, opened 2026-11-30)

## Problem
`builtin-upatch.c` `cat_from_attach_err()` does not handle `-E2BIG`. A per-hook trampoline that is full fails
at `link_create`, and the loader reports `category: "unknown"` with "attach or pin failed" — the message does
not name which hook filled up.

## Proposed change
1. `cat_from_attach_err()`: add `case -E2BIG: return "hook_full";` (or `attach_limit_reached` — pick one and
   keep it stable in docs).
2. In the `link_create` failure path (near `rep_fail(sl->rep, "link_create", ...)` around line 2762),
   include the hook name when `ret == -E2BIG`, e.g. `hook full: lsm/file_open has no free slots`. The failing
   program/hook can be taken from `prog_specs[i]` (prog kind/hook) or the loader ctx.
3. Docs: update `Documentation/operate/plan/scalability.rst` to state that a full hook fails with
   `category: "hook_full"` and names the hook, instead of `unknown`.
4. Unit test: a case feeding `-E2BIG` into `cat_from_attach_err` (or the link_create path) asserting the
   new category and message.
5. (optional, same issue) per-hook active link counts in `shirudo status` (text + JSON) — larger scope;
   split into its own issue/PR if s/d/d is wanted.

## Test plan (needs the project test VM / toolchain)
- `make -C testing unit/...` (direct-gcc cases may work on this host); on the test VM, a full-trampoline
  upatch should fail with the explicit category + hook name instead of "unknown".

## Not done
Implementation not started — this note only scopes the change. Host container cannot load eBPF; testing
must happen on the project's VM setup. Do not merge as-is.
