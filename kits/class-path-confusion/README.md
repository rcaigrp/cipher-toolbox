# Class: Path / identity confusion (container vs application)

Detection kit for the class where the action the app dispatches on is derived from the raw request path instead of the path the container/proxy decoded and normalized.

## Files
- `DETECTIONS.md` — hunt queries / config review notes.
- `FORESIGHT.md` — class write-up.
- `edge_path_mismatch.yml` — detection (Sigma-style) for edge-authorized requests with distinct decoded/normalized path.
- `check_exposure.sh` — read-only local scan for raw-path/config dispatch patterns.

## Usage
```
./check_exposure.sh [path] [--help]
```
Defaults to the current directory. Exits 2 if the target is missing. Prints matching lines; it is a triage aid, not a proof of a vulnerability.

## Tests
`tests/test_check_exposure.sh` — creates sample data and asserts the scan flags raw-path patterns and exits 2 on a missing target.
