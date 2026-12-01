# class-header-spoof-auth
Pattern: reverse proxies/auth gateways trusting client-supplied headers for routing/authz decisions.
- FORESIGHT.md: analysis
- detections/spoof_headers_hunt.md: Sigma/pseudo-rules/hunt queries
- scripts/check_exposure.py: read-only local checks (tested)
- tests/test_check_exposure.py: pytest (sample-data checks)
