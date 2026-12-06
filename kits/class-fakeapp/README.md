# class-fakeapp
Heuristic kit for spotting fake/impersonation app-store & download pages.
See FORESIGHT.md for pattern and early-warning signs.

Files:
- `rules/fake_app_lure.yar` — YARA rule: brand + download language on hyphenated host/page.
- `scripts/check_exposure.py` — read-only domain/URL scorer (no network).

Usage:
  python3 scripts/check_exposure.py <host1> [host2 ...]
  yara rules/fake_app_lure.yar <file-or-host>

Tests: python3 -m pytest test_check_exposure.py -q
