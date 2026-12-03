# secret-sweep

Read-only scan of a folder for accidentally committed secrets: AWS access keys, GitHub PATs, Slack/Google/Stripe tokens, PEM private keys, and generic `TOKEN=...`-style assignments.

## Install
No dependencies (Python 3 stdlib).

## Usage
```
python3 secret_sweep.py [path] [-q]
```
- `path` — folder to scan (default: cwd)
- `-q` — print only the finding count
- Exit 0 = clean, 1 = findings, 2 = usage error

## Safety
Read-only; no network; never prints full secrets (masked `AKIA…CDEF`); skips `.git`, `.venv`, `node_modules`, binary/large files; never writes or modifies anything.

## Example
```
$ python3 secret_sweep.py tests/sample_dirty
config.env:1  [AWS Access Key ID]  AKIA…CDEF
config.env:2  [GitHub PAT (classic/fine)]  ghp_…AAAA
config.env:2  [Generic secret assignment]  ghp_…AAAA
config.env:3  [Generic secret assignment]  hunt…ter2
4 finding(s) under ...
```

## Tests
`tests/sample_clean/` (expect 0 findings) and `tests/sample_dirty/` (expect findings). Run:
```
python3 secret_sweep.py tests/sample_clean   # exit 0
python3 secret_sweep.py tests/sample_dirty   # exit 1
```

## Limitations
Heuristic regex-based detection; it will miss custom formats and will false-positive on example values. Tune patterns in `PATTERNS` for your env.
