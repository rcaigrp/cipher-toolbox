# Shirudo Contribution Ideas

## 1. Unit Tests for upatch_table.c and similar.c

**Status:** Drafted
**Description:** Create unit tests for the `upatch_table.c` and `similar.c` utility modules that lack test coverage.

**Difficulty:** Medium
**First Step:** 
- Create a new test file in `testing/unit/` directory
- Implement tests for functions in both files:
  - `upatch_table.c`: `upatch_age_sec()`, `upatch_table_print()`, `upatch_table_emit_json()`
  - `similar.c`: `edit_distance()`, `suggest()`, `resolve()`

**Rationale:** These are core utility modules used by the CLI for displaying loaded upatches and command completion. They lack unit tests, making them a good candidate for improving test coverage.

## 2. Documentation Improvements

**Status:** Not started
**Description:** Help improve documentation for existing features or clarify unclear aspects of the project.

**Difficulty:** Easy to Medium
**First Step:** 
- Review current documentation in `docs/` directory
- Identify areas that could be clearer or more complete
- Submit a PR with improvements

## 3. Kernel Patch Testing

**Status:** Not started
**Description:** Investigate and contribute to testing of kernel patches related to eBPF functionality.

**Difficulty:** Hard
**First Step:** 
- Review the kernel patches in `upatches/kernel-cve/`
- Identify test cases that could be added or improved

## 4. Functional Test Coverage

**Status:** Not started
**Description:** Add functional tests for existing upatch functionality to improve reliability.

**Difficulty:** Medium
**First Step:** 
- Identify functional tests in `testing/functional/upatch/` that are missing
- Create new test scripts for uncovered scenarios

## 5. Fuzzing Target Enhancement

**Status:** Not started
**Description:** Improve or add fuzzing targets for core components.

**Difficulty:** Medium
**First Step:** 
- Review existing fuzzing targets in `testing/fuzz/`
- Identify areas where additional coverage would be beneficial