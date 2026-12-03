# Fix: report hook_full explicitly on -E2BIG at link_create (Issue #400)

Attaches an explicit `case -E2BIG: return "hook_full"` in `cat_from_attach_err()` in `builtin-upatch.c` so a full trampoline hook fails with a named category instead of "unknown". Small, additive; default "unknown" path unchanged.

Not tested on the host (no kernel/eBPF here); the change is tiny. Docs and a unit test (issue #400 asks for both) not included yet.

First step: Ryan sends to shirudo-dev/shirudo; pair with docs + unit test.
