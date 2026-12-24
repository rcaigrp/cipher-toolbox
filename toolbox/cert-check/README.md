# cert-check — read-only TLS certificate hygiene checker

Single-file Python tool (`certcheck.py`, **standard library only** — no venv, no
pip installs). Two modes, both safe by design:

- **`live`** — connects over TLS to `host:port` endpoints **you** name, and reports
  the leaf certificate's validity window, hostname/SAN match, negotiated TLS
  version + cipher, key size, signature algorithm, and expiry status.
- **`files`** — scans a directory tree for certificate files (PEM
  `.pem/.crt/.cer`, DER `.der/.cert`) and reports the same facts, with **no
  network at all**. Includes a small built-in DER/ASN.1 X.509 parser, so it does
  not require the `openssl` binary.

It never writes anything, never exploits anything, and only ever talks to
endpoints you explicitly name. A cert that cannot be read/parsed is reported as
`unknown` — fail-open is never allowed.

## Install

Nothing to install beyond Python 3.10+:

```sh
cp -r cert-check/ /opt/yourtools/   # or clone wherever
python3 certcheck.py --help
```

## Usage

```sh
# Live: check one or more endpoints (hostname is checked against SAN/CN)
python3 certcheck.py live mail.example.com
python3 certcheck.py live mail.example.com:443 https://alt.example.org --warn-days 45

# Files: sweep a directory tree for cert files
python3 certcheck.py files /etc/ssl/certs
python3 certcheck.py files ./configs --json | jq '.results[] | select(.severity=="fail")'
```

Useful flags (both subcommands):

| flag | meaning |
|---|---|
| `--warn-days N` | warn when a cert expires within N days (default 30) |
| `--fail-on {warn,fail,unknown,never}` | exit 1 threshold (default `warn`) |
| `--json` | machine-readable output for pipelines |
| `live --no-verify` | still report verification errors, but don't fail on them |
| `live --expect-host NAME` | check SAN/CN against NAME instead of the target host |
| `files --include-keys` | also scan private-key files (checks key size only; never prints key material) |

### Exit codes

| code | meaning |
|---|---|
| 0 | no finding at or worse than `--fail-on` |
| 1 | at least one finding at that level |
| 2 | usage / I/O error |

## What it flags

- **fail**: expired or invalid certificate; hostname/SAN mismatch; verification
  failure (live); RSA < 2048 bits; EC curves with < 112-bit security (P-192,
  secp160r1, …); unknown EC curves below 224-bit field; weak signature
  algorithms (MD5/SHA-1); TLS < 1.2 or export/NULL ciphers (live).
- **warn**: expiry within `--warn-days`; self-issued certs; RSA 2048-bit edge;
  EC curves whose strength table is unknown.
- **info**: everything else (clean certs still get an "ok"/"info" line so the
  scan is auditable).

Key-size notes: EC strength is judged by *security level*, not raw field size
(P-224's 224-bit field is acceptable at 112-bit security; P-192's is not).
For EC curves not in the built-in table, the field size is estimated from the
public-key point encoding (uncompressed `0x04||X||Y` → 2 coords), so P-192
points estimate as 192 bits, never 2x that.

## Files

```
certcheck.py                    the tool (stdlib only)
tests/test_certcheck.py         45 stdlib-unittest cases (offline)
tests/test_openssl_agreement.py 3 cross-checks of the DER parser's signature
                                algorithm and key size against `openssl x509`
                                (skipped automatically when openssl is absent)
tests/fix_oid_table.py          repairs a drifted OID_SIG table in certcheck.py
                                (idempotent; --check reports drift without writing)
tests/fixtures/                 16 PEM files = 9 synthetic certs: clean,
                                expired, expiring-soon, self-issued, MD5-signed,
                                RSA-1024, EC P-160/P-192/P-224/P-256
                                (certs + 7 private keys, for the key-size paths)
README.md                       this file
```

## Test

```sh
python3 -m unittest discover -s tests -v   # 48 tests, all offline

# Cross-check the parser against the system openssl, if installed:
python3 tests/test_openssl_agreement.py
```

All fixtures are synthetic certs generated for this suite — no real
infrastructure, no secrets.