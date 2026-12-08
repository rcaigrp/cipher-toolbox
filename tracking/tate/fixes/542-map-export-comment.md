# Fix: map_export comment claimed the timer is idle without destinations (#542)

## What it fixes
`builtin-config.c` printed "Empty JSON and OTLP destinations leave the installed timer idle", but `shirudo-map-export.timer` starts the service 5s after boot and 60s after each run regardless of settings; the service runs `upatch map --all` with only a ConditionPathExists. Also fixed the same stale sentence in `Documentation/reference/cli/config.rst` and dropped the stale "comment is wrong" note that referred to the old behavior.

## How tested
- `gcc -fsyntax-only -Iinclude -Ivendor/libbpf/include builtin-config.c` — exit 0.
- No full build/tests (host lacks tss2/OpenSSL 3.5/bpf target) — unverified end-to-end.

## Issue
#542
