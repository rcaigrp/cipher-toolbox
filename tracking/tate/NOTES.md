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