# kits/class-artifact-drift

Defense kit for the **artifact-drift** class: a security fix exists (patch,
fixed build, rotated artifact) but the inventory, the disk, the running process
and upstream each disagree about what is actually deployed.

## Files

| File | What it is |
|---|---|
| `FORESIGHT.md` | the pattern, variant analysis, early-warning signs, what to do now |
| `drift_check.py` | read-only exposure checker for classes D1-D4 (suite skew, running-vs-installed, floating tags, unowned components). `--help` for options. Pure stdlib. |
| `tests/test_drift_check.py` | 26 unit tests (stdlib unittest, no deps). Includes a real deleted-binary detection test and a test documenting a known blind spot. |
| `DETECTIONS.md` | what the detections cover, and what they deliberately do not |
| `detection/sigma/` | 3 Sigma rules (deleted/replaced exe, library replaced after start, update channel disabled/pinned) |
| `detection/hunt/artifact_drift_hunts.md` | 5 hunt queries: patch-not-loaded, tag-vs-digest, unowned binaries, lockfile-less apps, upstream signal watch |

## Why no Suricata/YARA rules

The class is a *state mismatch inside your own estate* -- there is no attacker
packet, payload or beacon to signature. Detection is host state (Sigma),
inventory disagreement (hunt queries) and upstream signal (advisory watch). See
`DETECTIONS.md`.

## Usage

```
python3 drift_check.py --host            # scan this host (read-only)
python3 drift_check.py --json            # machine-readable
python3 drift_check.py --expect openssl=3.5.4   # assert minimum versions
python3 -m unittest discover tests       # run tests (needs root for 2 of them)
```

No third-party dependencies. Tested 2026-12-26 on Debian: 26 tests, OK (2
skipped without root). On the test host it found real D1 suite skew (51 + 37
packages across bookworm/trixie).

Defensive only: read-only checks, no exploit code, no network scanning.
