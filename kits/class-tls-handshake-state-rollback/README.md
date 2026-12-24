# class-tls-handshake-state-rollback

Class kit: **TLS handshake state committed before final verification** —
clients that keep "ECH accepted / which name am I validating against" state
from the *first* server flight and never roll it back when the handshake is
rejected, retried, or finalised by a later message.

Confirmed instances of the class:

- **CVE-2026-120665** — OpenSSL 3.5 ECH client: ECH-rejecting HelloRetryRequest
  switches cert verification to the ECH `public_name` but doesn't treat the
  rejection as final; a following ServerHello completes the handshake with the
  wrong name checked. NVD: CVSS 3.1 9.8, CWE-295, published 2026-12-01,
  advisory https://openssl-library.org/news/secadv/20261201.txt, fix commits
  335f8eca… / d04683cb…. Not in CISA KEV as of 2026-12-20 (checked).
- **Go crypto/tls** — `echAccepted` + inner `serverName` not rolled back when
  the final ServerHello rejects ECH (RFC 9849 §6.1.5 MUST terminate). Reported
  to oss-security 2026-12-19. No CVE known yet from my material — negative-day.

## Contents

```
FORESIGHT.md                          the pattern, variant analysis, do-now list
README.md                             this file
detections/
  suricata_ech_mismatch.rules         ECH-extension anomaly + HRR burst rules
  sigma_tls_state_anomalies.yml       endpoint-side crash / verify-failure hunts
  hunt_queries.md                     inventory + exposure hunt queries
scripts/
  ech_exposure_check.py               READ-ONLY exposure check (stdlib only)
samples/
  test-leaf.pem                       dummy self-signed cert for offline tests
tests/
  test_ech_exposure_check.py          offline regression tests (unittest)
```

## Usage

```bash
# local exposure sweep (read-only; exit 0 = no findings, 1 = findings)
python3 scripts/ech_exposure_check.py --dns example.com --cert /path/leaf.pem

# offline parsing only (no network): a cert PEM and/or an ECHConfigList (b64 or file)
python3 scripts/ech_exposure_check.py --cert samples/test-leaf.pem \
    --ech AFL+AABOACABAQBAEREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREREQAGEwETAhMD

# JSON for fleet collection
python3 scripts/ech_exposure_check.py --dns example.com --json
```

The check script is defensive and read-only: it reports local OpenSSL/Python/Go
and browser versions, counts ECH config files, optionally does one benign TLS
probe or DNS lookups for `_ech.` records you name, and parses a certificate /
ECHConfigList offline. It never connects anywhere you didn't name, never
sends crafted handshakes, and contains no exploit code.

## Test status (re-reviewed 2026-12-21)

- `tests/test_ech_exposure_check.py`: **19 tests, all passing**, offline
  (no sockets). Run:
  `python3 -m unittest discover -s tests -v`
  Covers cert-name extraction on `samples/test-leaf.pem`, ECHConfig parsing
  (valid / wrong-version / over-long / short / bad base64), the
  `cross_check` public_name paths, and the CLI (`--help`, text mode,
  `--json`, `--cert` + `--ech` together, `--ech` from a file, and the
  malformed-input cases below).
- `ech_exposure_check.py`: text mode, `--json` mode (valid JSON), `--cert`
  (SAN=['example.invalid','www.example.invalid'] CN=['example.invalid']) and
  `--ech` (1 config, 0 structural issues) all run clean. Exit code 1 with
  findings, 0 without, as designed.

### Fixed during review (2026-12-21)

Three real crashes on ordinary bad input, all of which dumped a Python
traceback instead of a message, plus two file-handle leaks:

1. `--probe HOST:PORT` with a non-numeric port (`127.0.0.1:notaport`) raised
   `ValueError: invalid literal for int()`. Now:
   `error: --probe port 'notaport' is not a number`.
2. `--probe` with an out-of-range port (`:0`, `:99999`) connected with a
   garbage port. Now: `error: --probe port 0 is not in 1-65535`.
3. `--ech <directory>` raised `IsADirectoryError`, and an unreadable `--ech`
   file raised `PermissionError`. Now: `error: --ech <dir> is a directory…`
   and `error: cannot read --ech file <f>: …`.
4. `_pem_to_der()` and the `--ech` file read left file handles open
   (ResourceWarning); both now use `with`.

All four are now regression-tested in `tests/`.

### Still true from the earlier pass

- `suricata_ech_mismatch.rules`: all 3 rules pass
  `suricata -T` (Suricata 7.0.10, re-run 2026-12-21; needs root for the
  default `/var/log/suricata` log dir). Not run against a live capture.
- `sigma_tls_state_anomalies.yml`: parses as valid multi-doc YAML (2 rules).
  Not ingested into a SIEM here.
- `hunt_queries.md`: all 4 bash blocks pass `bash -n`.
- `CVE-2026-120665` re-checked against NVD: present, CVSS 9.8 CRITICAL,
  CWE-295, published 2026-12-01, status "Awaiting Analysis", not in KEV.

## What this kit is NOT

Not a mitigation script: there is nothing to "dry-run mitigate" at the network
layer for this class beyond patching and DNS hardening, both of which are
host/OS actions, so the kit stays detection + exposure-check only (deliberate
scope call).