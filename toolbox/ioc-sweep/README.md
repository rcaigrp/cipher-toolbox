# ioc-sweep

Read-only sweep of local text/log files for indicators of compromise: IPs, domains, URLs, hashes (MD5/SHA-1/SHA-256) and arbitrary text substrings. Uses only the Python standard library; never modifies files.

## Install
No dependencies. Requires Python 3.9+ and a LF/UTF-8 indicator file.

## Usage
```
python3 ioc_sweep.py <path>... --indicators indicators.txt
cat log.txt | python3 ioc_sweep.py - --indicators indicators.txt
python3 ioc_sweep.py ./logs --indicators indicators.txt --json --max-hits 50
```

Indicator file format, one per line (`#` starts a comment):
```
ip:192.0.2.10
domain:evil.example.test
url:https://evil.example.test/payload
hash:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
text:malicious-marker
# or bare value: auto-classified (ip/domain/url/hash/text)
```
Note: a domain indicator also matches when it appears inside a URL (expected).

Exit codes: 0 = no matches, 1 = matches found, 2 = error (bad input/indicators).

## Tested
`python3 test_ioc_sweep.py` — 6 hits on a synthetic sample, clean-file exit 0, bad-indicator exit 2.
