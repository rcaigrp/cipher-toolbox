# Shirudo Contribution Ideas

## Core Utility Tests

### Status: Drafted (patch for Ryan to send)
- **Issue**: `upatch_table.c` and `similar.c` lack unit tests.
- **Description**: Added `testing/unit/similar.c` (8 cases) and `testing/unit/upatch_table.c` (3 cases). Patch at tracking/tate/fixes/unit-tests-similar-upatch-table.patch; tested with gcc directly (host lacks full toolchain).
- **Difficulty**: Medium
- **First step**: Land when host toolchain is available; otherwise send to Ryan for manual run.

## Documentation Review

### Status: Not Started
- **Issue**: Documentation could be improved for clarity and completeness.
- **Description**: Review the documentation in `docs/` directory for areas that could be clearer or more complete.
- **Difficulty**: Easy
- **First step**: Review current docs for gaps.

## Functional Testing

### Status: Not Started
- **Issue**: Missing upatch scenarios in `testing/functional/upatch/`.
- **Description**: Identify and add missing functional tests for upatch scenarios.
- **Difficulty**: Medium
- **First step**: Review existing functional tests to identify gaps.

## Fuzzing Coverage

### Status: Not Started
- **Issue**: Review fuzzing coverage for additional test scenarios.
- **Description**: Examine `testing/fuzz/` for useful additional coverage.
- **Difficulty**: Hard
- **First step**: Review existing fuzzers and identify areas for improvement.