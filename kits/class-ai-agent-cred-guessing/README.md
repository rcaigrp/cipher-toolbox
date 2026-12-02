# class-ai-agent-cred-guessing
Class: password/credential guessing against machine and AI-agent accounts.

- FORESIGHT.md: pattern, variants, watch signs, hardening
- check_exposure.py: read-only local SSH exposure check (tested)
- detections.yar: trivial YARA rule for Go-SSH fingerprint

- tests/test_check_exposure.py: small test for check_exposure.py (run: python3 tests/test_check_exposure.py)
