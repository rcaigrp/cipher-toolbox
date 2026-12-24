# class-smb-signing-integrity — SMB signing / session-integrity exposure kit

Defensive kit for the **SMB session-integrity bug class**: places where SMB's
authentication / signing / encryption layer is weaker than administrators assume, so a
network-adjacent attacker can *forge* signed traffic, *coerce* a machine into
authenticating, or *relay* a legitimate authentication elsewhere.

Current trigger: **CVE-2026-126983** (SMB3 AES-128-GMAC signing nonce reuse on session
bind — confirmed in the CVE.org record, published 2026-12-11, assigner Red Hat; affected:
Samba and RHEL 10 packages). Background and the class history are in `FORESIGHT.md`.

Everything here is read-only detection and posture review. Nothing in this kit probes a
remote host, sends a packet to port 445, or changes system state.

## Files

- `check_exposure.py` — read-only check of **this host's** SMB posture (listeners,
  Samba version vs. the patched versions, smb.conf signing/encryption policy, NTLM).
- `FORESIGHT.md` — the class, the CVE, patch/mitigation status, and the response playbook.
- `detections/class-smb-signing.rules` — Suricata rules (445 segmentation canary, legacy
  SMB2 negotiation, session-setup error-status, 4420/RDMA, fan-out).
- `detections/class-smb-signing.yml` — Sigma rules (coercion, machine-account auth to
  non-DC hosts, session-bind from an unexpected transport, NTLM where Kerberos is expected).
- `detections/hunt-queries.md` — KQL / Splunk / PowerShell hunt queries for the preconditions.
- `TESTING.md` — what was run on this machine and the results.
- `tests/run_tests.sh` — the test suite (see below).
- `tests/fakebin/smbd`, `tests/fakebin_old/smbd` — fake `smbd` stubs (patched / old version).
- `tests/fakeetc/smb.conf`, `tests/fakeetc/smb_hardened.conf` — sample smb.conf fixtures.

## Usage

```
python3 check_exposure.py --help      # usage
python3 check_exposure.py             # check this host (defaults to /etc/samba/smb.conf)
python3 check_exposure.py --conf /path/to/smb.conf
```

Exit codes: `0` = no findings, `1` = findings (printed), `2` = bad usage.
The script never opens a connection to port 445 and never writes anything.

## Tests

```
sh tests/run_tests.sh
```

Covers: `--help`, bad-argument handling, the two smb.conf fixtures, the fake old/patched
`smbd` on PATH, a clean run on this host, `suricata -T` rule loading, and Sigma YAML parse.
Result on this machine: **10 passed, 0 failed**.

## Tuning the detections

The Suricata rules are generic port/payload canaries and work as shipped. The Sigma rules
use **template field names** (`SourceIp`, `TargetComputerName`, `EventID`) that must be
mapped to your collector's schema, and they carry an example `filter_known_dc` allowlist
(`10.0.*`) that is **not** your inventory — replace it or your first action is to review
the filters before enabling the rules.