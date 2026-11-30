# Shirudo Contribution Ideas

## Core Utility Tests

### Status: Drafted (patch for Ryan to send)
- **Issue**: `upatch_table.c` and `similar.c` lack unit tests (#255).
- **Description**: Added `testing/unit/similar.c` (8 cases) and `testing/unit/upatch_table.c` (3 cases). Patch at `tracking/tate/fixes/unit-tests-similar-upatch-table.patch`; 11/11 cases pass via direct gcc run. Full `make -C testing unit/...` blocked: host lacks tss2 >= 4.0, OpenSSL 3.5+ and clang `-target bpf` (config aborts).
- **Difficulty**: Medium
- **First step**: Land when host toolchain is available; otherwise send to Ryan for manual run.

## Documentation Review

### Status: Not Started
- **Issue**: #422 (docs: quick guides → local registry/publish package) and #150 (index page copy).
- **Difficulty**: Easy
- **First step**: Review docs for gaps in `docs/` and #150/#422.

## Kernel Robustness

### Status: Not Started
- **Issue**: #38 (sb_umount walk breaks systemd units, 💬6), #290 (make -C testing vm unprivileged Debian 13).
- **Difficulty**: Hard (kernel/validator context)
- **First step**: Read issues, sketch fix path.

## SBOM / Operator Fixes

### Status: Not Started
- **Issue**: #238, #239, #240 (SBOM drill-down scoping, unreadable local store, write-once image race).
- **Difficulty**: Medium
- **First step**: Review each issue for actionable scope.
