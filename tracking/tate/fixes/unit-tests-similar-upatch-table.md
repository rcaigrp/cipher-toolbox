# Unit tests for util/similar.c and util/upatch_table.c

## What it fixes
`testing/unit/similar.c` (8 cases) and `testing/unit/upatch_table.c` (3 cases), both previously untested modules.

## How tested
Compiled and ran directly with gcc against testing/unit/unit.c + the util objects; 11/11 cases pass.
Not run through `make -C testing unit/...`: this host lacks tss2, OpenSSL 3.5+ and clang -target bpf (config check aborts).

## Notes
- `resolve()` Tier 2 prefix pass returns the full match count (not capped) even when cap < count; test expects that.
- JSON emission test wraps in a parent object, matching builtin-status.c usage (emitter writes one object's content; caller wraps).
