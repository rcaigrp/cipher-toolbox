# workflow-scan

Read-only scanner for **risky patterns in GitHub Actions workflow files** —
the bug class of workflow misconfiguration that turns CI into a supply-chain
and credential-theft vector. It is not about one CVE: the same handful of
design mistakes (unpinned actions, untrusted context interpolated into
`run:`, `permissions: write-all`, secrets reachable from fork PRs) shows up
across thousands of public repos and in most real CI compromise chains.

Scanned rules:

| Rule | Severity | What it catches |
|------|----------|-----------------|
| W1 | HIGH/MEDIUM | `uses: owner/repo@<tag/branch>` — action pinned to a mutable ref instead of a full 40-hex commit SHA (`@main`/`@master`/`@develop` is HIGH, other tags MEDIUM) |
| W2 | HIGH | `${{ github.event.issue.title }}`, `github.head_ref`, PR title/body etc. interpolated into `run:`/`env:`/`with:` — classic script-injection sink |
| W3 | HIGH | dangerous `run:` commands: `curl … \| sh`, `eval $(…)`, `base64 -d \| sh`, `chmod 777`, writes into `/etc`, `sudo su/bash/sh` |
| W4 | HIGH | `permissions: write-all` at workflow or job level |
| W5 | HIGH | `secrets.*` referenced in a workflow triggered by `pull_request` / `pull_request_target` (fork-PR exposure) |

## Safety

- **Read-only.** Parses YAML, prints findings. Never executes anything,
  never touches the network, never writes files. There is deliberately no
  `--apply` mode.
- **Fail closed.** Unreadable or unparseable YAML → exit 2 (an error could
  be hiding findings).

## Install

Python 3.9+ and PyYAML. One venv per project, per house rules:

```sh
cd toolbox/workflow-scan
uv venv .venv && uv pip install pyyaml
```

(System-wide PyYAML also works: `python3 workflow_scan.py …`.)

## Usage

```sh
.venv/bin/python workflow_scan.py .github/workflows      # a repo's workflows
.venv/bin/python workflow_scan.py path/to/repo           # dir; prefers .github/workflows/
.venv/bin/python workflow_scan.py ci.yml --json          # one file, JSON output
.venv/bin/python workflow_scan.py . --max-findings 500
```

Exit codes: `0` = no HIGH findings, `1` = HIGH findings present,
`2` = usage error / unreadable / unparseable file.

For CI: run it on every PR that touches `.github/workflows/**`; exit 1
blocks the merge gate.

## Examples

Findings on the bundled risky samples (real output):

```
$ .venv/bin/python workflow_scan.py samples/risky
workflow_scan 1.0.0 — 2 file(s) scanned

samples/risky/ci.yml: 6 finding(s)
  [HIGH] W4 top-level permissions: write-all (line 4)
  ...
Summary: HIGH=8 files=2 errors=0
```

JSON mode: `--json` prints `{tool, version, files_scanned, high_findings,
results:[{file, findings:[{rule,severity,title,line,detail}]}], errors}`.

## Tests

```sh
.venv/bin/python test_workflow_scan.py   # 12 checks; prints "12 passed, 0 failed"
```

Covers: clean sample → 0 findings/exit 0; risky fixtures → expected rule
sets fire and exit 1; malformed YAML → exit 2 (fail closed); directory
discovery; `--json` validity; `--help`.

Fixtures in `samples/` are inert — placeholder `example.invalid` URLs,
made-up action names, no real credentials.

## Limitations

- Heuristic, not a verdict: W2 flags any untrusted-context interpolation
  even where a maintainer argues it is safe; W3 matches command *text*, not
  actual effect. Review findings before acting.
- Does not evaluate `if:` conditions, reusable workflows (`uses:` at job
  level), or action repo internals — it checks *your* workflow text only.
- YAML 1.1 quirk handled: `on:` parses as boolean `True` key; both forms
  are accepted.