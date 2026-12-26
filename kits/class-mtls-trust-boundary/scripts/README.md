# mTLS trust-boundary exposure check

`scripts/check_mtls_exposure.sh` is a **read-only** host check for the class described in
`FORESIGHT.md` (peer-identity checks in mTLS decided by the wrong code / wrong input / stale
state). It:

1. Queries the dpkg database for wolfSSL (class-fixed in 5.9.6) and reports the system OpenSSL.
2. Scans `/usr/lib`, `/usr/local/lib`, `/opt` for TLS library objects **not** owned by dpkg
   (appliance-style bundled libs) and prints any version string found in them.
3. If nginx is installed, lists `ssl_verify_client` / `ssl_client_certificate` /
   `ssl_verify_depth` directives and warns when `ssl_verify_depth` is missing.
4. Lists Go binaries (crypto/tls resumption/Config-mutation class, CVE-2025-68121).

Exit codes: `0` = no known-class exposure found, `1` = exposure found, `2` = usage error.

Run: `./scripts/check_mtls_exposure.sh` — no arguments, no network, no writes.

Tests: `tests/test_check_mtls_exposure.sh` (uses a fake `dpkg-query` in a temp dir; cleans up).