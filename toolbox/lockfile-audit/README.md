# lockfile-audit
Read-only supply-chain lockfile audit. Scans a lockfile or directory for: unpinned
requirements, range specs, missing integrity hashes, malformed go.sum, and missing
Terraform provider/hash entries. Never writes, never installs, never network.

## Use
`python3 lockfile_audit.py <path>` (file or dir, recursive). Exit 0 = clean, 1 = findings, 2 = path error.
`--quiet` prints only findings.

## Tested
`bash tests/run_tests.sh` — 3 checks pass on sample data (requirements range/unpinned,
missing integrity, terraform provider entries, empty go.sum tolerance).
