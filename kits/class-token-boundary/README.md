# class-token-boundary — identity/token boundary confusion

Defensive kit for the bug class where products build identity/scope/session keys or
authorization decisions by concatenating structured data with structural characters
(`:`, `|`, `&`, `=`, `;`) or by re-parsing normalized inputs, so two principals
collapse to one parsed identity or a policy is bypassed by a normalization mismatch.
See `FORESIGHT.md` for the pattern, evidence and variant analysis.

## Contents

```
check_exposure.py            read-only exposure scanner (no network, no writes)
detections/
  token_boundary.rules       Suricata rules: delimiter injection into state/scope/identity params
  token_boundary_session_key.sigm  Sigma: session/scope key anomalies in app logs
  token_boundary_delim_join.yara   YARA: delimiter-join key-construction shapes in source
  cross_principal_same_key.hunt.md SIEM hunt: same parsed key used by >1 principal
tests/
  positive_sample.py         code with delimiter-join smells (should be flagged)
  negative_sample.py         clean code (should pass)
  sample_nginx.conf          policy shapes (should be flagged)
  test_check_exposure.py     pytest suite for the scanner (5 tests)
  test_dryrun_rules.py       loopback/in-process dry-run of the Suricata rule shapes
```

## Usage

```sh
python3 check_exposure.py [--json] PATH [PATH ...]   # default: current dir
# exit 0 = no signals, 1 = signals found, 2 = usage error

sudo python3 tests/test_dryrun_rules.py    # rule-shape dry-run (loopback only)
python3 -m pytest tests/test_check_exposure.py -q
```

The scanner and dry-run never send network requests, never modify files, and touch
only 127.0.0.1 / the given local paths. All samples contain fake credentials.

## Tested on this computer (2026-12-12, Debian, python 3.11)

- `python3 -m pytest tests/test_check_exposure.py -q` → **5 passed**
- `sudo python3 tests/test_dryrun_rules.py` → **8/8 cases OK, RESULT: PASS**
  (AF_PACKET loopback capture was blocked in this environment; the test degrades to
  in-process scapy build+dissect, which exercises the same rule PCREs)
- `python3 check_exposure.py tests/sample_nginx.conf` → exit 1, 4 findings
- `python3 check_exposure.py /nonexistent` → exit 2 (usage error)