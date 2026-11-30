# Shirudo Project Tracking

## Check-in: Saturday 2026-11-28

### Summary of Changes Since Last Check-in

Since the last check-in, there has been a significant amount of documentation work and CI improvements in the Shirudo project:

1. **Documentation Enhancements**: The `CONTRIBUTING.md` file was completely rewritten with a new numbered rules format, and the FAQ was expanded with further questions.
2. **CI Improvements**: A new CI job was added to label and close stale issues and pull requests.
3. **Kernel Development Updates**: The project continues to work on kernel patches for eBPF functionality.

### Current Status of Issues

- Issue #368, #371, and #379: These issues were mentioned in the previous check-in but lack sufficient detail to assess their current status or implementation.
- Issue #360: Reports a cold runtime image build failure for non-root users on Ubuntu 26.04.

### Testing Status

Upon investigation, I found that:
1. The `upatch_table.c` and `similar.c` utility modules do not have unit tests.
2. These are core utilities in the project (used by `shirudo status` and command completion).
3. There are no existing unit test files for these specific modules.

### Project Analysis

The project continues to be actively developed with focus on:
- Documentation improvements
- CI/CD enhancements
- Kernel-level eBPF functionality development
- Security hardening through upatch mechanisms

The codebase shows good modular design, but there's an opportunity for improving test coverage for core utilities.
## Check-in: Sunday 2026-11-29

### What changed since 2026-11-28
- GitHub: last push 2026-11-29T19:44:37Z; still no listed recent commits; one release `test-kernel-45212180772` (2026-11-23).
- Open issues now include #262 (microVM guest), #415 (pre-flight at lockdown=confidentiality), #414 (kernel-cve upatches on distro kernels: verifier reject / oops).
- Open PRs: #77, #85, #100, #150, #182, #213, #251, #252 (new: #182 task role binding, #213 bpffs ancestry + pivot_root, #252 upatch stray bytes).
- Note: issue #400 (report E2BIG for full trampoline) was in the last snapshot but not in this one; #360 not shown again.

### Contributed (draft)
- Added `testing/unit/similar.c` (unit tests for the did-you-mean helpers) and `testing/unit/upatch_table.c` (unit tests for `upatch_age_sec` and `upatch_table_emit_json`).
- Patch saved at tracking/tate/fixes/unit-tests-similar-upatch-table.patch (with .md).
- Not run via `make -C testing unit/...` because this host lacks tss2, OpenSSL 3.5+, and clang -target bpf (config check fails); compiled and ran the two suites directly with gcc instead. 11 cases pass (8 similar + 3 upatch_table).

### Testing status
- Prior notes said upatch_table.c and similar.c lack unit tests; still true before this check-in. In-tree unit test framework noted: testing/unit/<module>.c compiled via Makefile.shirudo/UNIT_SRCS.
