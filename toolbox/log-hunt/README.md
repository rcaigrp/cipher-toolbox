# log-hunt
Read-only hunt for exploitation patterns in logs (auth failures, traversal, SQLi,
cmd injection, XSS, scanner probes, suspicious UA, HTTP 4xx/5xx).

## Usage
    python3 log_hunt.py <logfile>... [--json] [--max-hits N]
    cat auth.log | python3 log_hunt.py -

## Notes
Heuristic, not a verdict. False positives expected; review samples before acting.
