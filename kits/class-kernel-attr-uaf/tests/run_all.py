#!/usr/bin/env python3
"""
run_all.py — run the whole class-kernel-attr-uaf test suite with no extra
dependencies (no pytest needed). Defensive only; touches nothing on the host.

Named in README.md and in tests/test_*.py docstrings.

Usage:  python3 tests/run_all.py        # or: python3 tests/run_all.py -v
Exit code 0 = all tests passed, non-zero = failure.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=HERE, pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2 if "-v" in sys.argv else 1)
    result = runner.run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())