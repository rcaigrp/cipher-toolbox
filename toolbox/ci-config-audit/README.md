# ci-config-audit

Read-only audit of CI/CD pipeline configuration for dangerous patterns
(supply-chain / credential-theft risk classes). Pure Python 3 stdlib — no
dependencies, no network, and it **never executes or fetches anything it scans**
(config is parsed as text/regex, not run).

## Install
```
python3 ci_config_audit.py --help
```

## Usage
```
python3 ci_config_audit.py [--path PATH] [--repo-owner OWNER]
                           [--json FILE] [--fail-on {low,medium,high,critical}]
                           [--strict]
```
- `--path PATH` — repo root to scan (default: `.`); a single file also works
- `--repo-owner OWNER` — GitHub org/user owning first-party actions; those are
  exempt from the pinning rules (owner == repo owner, or a `./` local action)
- `--json FILE` — also write a machine-readable report:
  `{"scanned": [...], "findings": [{rule, severity, title, location, detail}]}`
- `--fail-on SEV` — exit 1 only on findings at/above this severity
  (default `low`; `info` never fails the run)
- `--strict` — exit 1 if there is **any** finding at all, `info` included

Exit codes: `0` clean · `1` findings (at/above threshold) · `2` path not found.

## What it scans
| File type | Where |
|---|---|
| GitHub Actions | any `*/workflows/*.yml\|*.yaml` (typically `.github/workflows/`) |
| GitLab CI | `<repo-root>/.gitlab-ci.yml` |
| Jenkins | `Jenkinsfile*`, `*.jenkins` — line heuristics only (Groovy isn't parsed) |

## Rules
**GitHub Actions**
| Rule | Sev | Checks |
|---|---|---|
| PRT001 | critical | `pull_request_target` + checkout of the PR head (the classic PR supply-chain footgun) |
| PRT002 | critical | `pull_request_target` job with `access: write` / `permissions: write-all` |
| PRT003 | high | `pull_request_target` job references `secrets.*` |
| ACT001 | high | third-party action pinned to a mutable tag (`@main`, `@v3`) |
| ACT002 | medium | third-party action not pinned to a commit SHA (branch or floating major tag) |
| ACT003 | info | third-party action pinned to a full commit SHA (good — informational) |
| RUN001 | high | self-hosted runner under a `pull_request*` trigger |
| WFR001 | high | `workflow_run` trigger combined with `secrets.*` in the same file |
| SHL001 | high | untrusted event input (`github.event.comment/issue/review/discussion`) interpolated into a `run:` step |
| BASH01 | low | bash started with an unbounded history file |
| PERM001 | medium | no top-level `permissions:` block (token gets default permissions) |

**GitLab CI**
| Rule | Sev | Checks |
|---|---|---|
| GL001 | medium | jobs defined but no `include:` block (remote/external YAML control) |
| GL002 | low | `rules:`/`rule:` mention `merge_request_event`/fork (untrusted-code job) |
| GL003 | medium | secret-looking value passed as a job variable |

**Jenkins** (line heuristics — review by hand)
| Rule | Sev | Checks |
|---|---|---|
| JK001 | high | `credentials(...)` bound inside a `sh`/`bat` step line |
| JK002 | medium | `checkout(` referencing a non-local `$GIT_*` variable |

## Sample data & tests
```
python3 tests/test.py     # 30 checks against samples/, exits 0 when all pass
```
- `samples/bad/` — one GitHub workflow with PRT001/PRT003/ACT001/ACT002/ACT003/
  RUN001/SHL001/BASH01/PERM001, a `workflow_run` + secrets workflow (WFR001), a
  `.gitlab-ci.yml` (GL003) and a `Jenkinsfile` (JK001, JK002)
- `samples/good/` — SHA-pinned actions and a clean Jenkinsfile: no PRT/JK rules,
  only ACT003 info

Quick manual check:
```
python3 ci_config_audit.py --path samples/bad    # exits 1, prints findings
python3 ci_config_audit.py --path samples/good   # exits 0
```

## Files
- `ci_config_audit.py` — the tool
- `tests/test.py` — fixture-driven tests (runs the tool as a subprocess)
- `samples/bad/`, `samples/good/` — fixtures
- `drafts/ci-config_audit_draft.py` — an earlier draft kept for reference; not
  used by the tests. It differs only by splitting RUN001 into RUN001/RUN002 by
  trigger type.

## Safety
Read-only. Scans text only: nothing scanned is executed, sourced, fetched or
written anywhere except the `--json` file you name.