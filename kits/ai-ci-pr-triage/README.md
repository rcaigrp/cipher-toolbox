# ai-ci-pr-triage — AI-assisted triage of malicious / AI-generated CI pull requests

## The threat

Attackers are now using agentic AI to run pull-request supply-chain attacks against CI
pipelines at machine speed. The canonical recent case is the **prt-scan** campaign
(Wiz Research, 2026-04-04, "Six Accounts, One Actor"):

- A single actor (six GitHub accounts, ezmtebo/elzotebo et al.) opened **500+ malicious
  PRs across six waves starting 2026-03-11** — three weeks before public disclosure by
  researcher Charlie Eriksen on April 2.
- Each PR targeted GitHub Actions workflows using the `pull_request_target` trigger with
  the classic anti-pattern: the workflow runs **in the base-repo context with write token
  and secrets** while checking out and executing **attacker-controlled code** from the PR.
- The payloads evolved between waves: from crude bash to **AI-generated, repository-aware
  payloads** that match repo conventions (Go test layout, pytest `conftest`, npm script
  hooks) and inject code into idiomatic-looking files, plus workflow-log exfiltration
  markers (`==PRT_EXFIL_START_<nonce>==`, `PRT_GIT_AUTH=`, `PRT_LABEL_BYPASS_<nonce>=`).
- Confirmed impact: at least two npm packages compromised; credential theft of AWS keys,
  Cloudflare API tokens, Netlify auth tokens. Roughly a **10% success rate** — but at
  hundreds of attempts that is dozens of compromises.

Why it matters for a security team: identifying vulnerable workflows, crafting plausible
injection points and adapting to tech stacks used to require skill and manual orchestration.
Agentic tooling now does fork → analyze → inject → submit automatically. Manual PR review
alone does not scale against it.

## Who is exposed

Any repo/organization where:
- any workflow uses `pull_request_target` (especially from forks) and checks out or
  executes PR-controlled code, or interpolates `github.event.*` into `run:` steps;
- contributors can open PRs (public repos, OSS with drive-by contributions);
- the workflow token or org secrets are powerful (write, packages:write, secrets read);
- maintainers triage PRs by title alone — prt-scan PRs used uniform titles like
  `ci: update build configuration` and generic bodies.

## The countermeasure

`guard.py` triages PR diffs and workflow files with **rules first, AI second**:

1. **Static rules (no model needed)** — scans `.yml/.yaml` workflow files and PR diff
   patches for the prt-scan class:
   - `pull_request_target` + checkout of PR head / `github.event.pull_request.head.*`
     interpolation into `run:`;
   - credential-access markers: `git config … extraheader`, `_TOKEN`/`SECRET` env reads
     combined with outbound network (`curl`, `wget`, `nc`);
   - payload markers: `PRT_EXFIL`, `PRT_HARVEST`, `PRT_LABEL_BYPASS`, gzip|base64 of
     `env`, base64 blobs decoded by `base64 -d | sh|bash` (also `-D` / `--decode`);
   - encoded-then-executed payloads on an added diff line: `eval`/`exec` wrapping
     `b64decode` / `atob` / `fromCharCode` (`DIF010`) — the obfuscation shape used by
     AI-generated, repository-aware payloads;
   - new/unusual files touched by the diff (executable scripts added outside obvious
     build dirs), plus uniform-title/generic-body heuristics for PR metadata.
2. **AI triage (pluggable)** — every rule-flagged diff is sent to an OpenAI-compatible
   chat endpoint (`LLM_URL`, default `http://127.0.0.1:8080/v1`, key from `LLM_API_KEY`)
   with a fixed, non-instructable triage prompt; the model returns a verdict
   (`malicious|suspicious|benign`) plus reasoning. The AI layer is advisory: it can raise
   the severity of rule hits and explain them, but the final verdict is computed
   deterministically from rules (AI cannot override to benign).
3. **Reports** — JSON and Markdown output with per-file findings and matched rule IDs,
   ready to pipe into a PR-check gate.

Exit code: `0` = nothing above `medium`, `1` = something `high` or `critical` found
(useful as a CI gate on PR metadata/patches), `2` = usage error.

### Rules-only mode

If `LLM_URL` does not answer (no model running), the guard runs on rules alone and notes
`ai_triage: unavailable` in the report. Nothing else changes.

## How to run

```
# Scan a directory tree of workflow YAML + PR patch files (recursively).
# Extensions scanned: .yml/.yaml/.patch/.diff/.txt, plus anything under a "workflow" dir.
# --path also accepts a single file instead of a directory.
python3 guard.py --path samples/ --json out.json --md out.md

# File-list triage without a title (e.g. from `gh pr view --json files`)
python3 guard.py --pr-files .github/workflows/ci.yml src/a.py

# Scan with an LLM triage endpoint
LLM_URL=http://127.0.0.1:8080/v1 python3 guard.py --path samples/

# PR metadata triage (title/body of one PR, e.g. from `gh pr view`)
python3 guard.py --pr-title "ci: update build configuration" \
                 --pr-body "Automated build configuration update." --pr-files src/a.py

# Tests (rules-only, no network)
python3 tests/test.py        # original behaviour suite (17 checks)
python3 tests/test_fixes.py  # regression suite for exit codes + rule gaps (22 checks)
```

## Non-AI controls that matter (the real fix)

- **Never** combine `pull_request_target` with checking out PR code. Use
  `pull_request` with `GITHUB_TOKEN` for untrusted code; if you need secrets with
  `pull_request_target`, run only base-repo code and never interpolate
  `github.event.pull_request.head.*` into `run:`.
- Least privilege: minimal `permissions:` block per workflow; `id-token` only when
  needed; protect org secrets with environment-scoped secrets and required reviewers.
- Do not echo `env` or `git config` credential lines in CI logs; scrub log output.
- Branch protection + required review from a maintainer who is not the PR author for any
  change to `.github/workflows/`; require signed commits there.
- Rate-limit / triage PR flood: identical titles/bodies across many PRs from fresh
  accounts is itself a signal (Wiz traced six waves precisely by account linkage).
- Egress control on self-hosted runners; short-lived, scope-limited tokens only.

## Sources

- Wiz Research, "Six Accounts, One Actor: Inside the prt-scan Supply Chain Campaign",
  2026-04-04 — https://www.wiz.io/blog/six-accounts-one-actor-inside-the-prt-scan-supply-chain-campaign
  (IOCs and payload phases quoted from this post.)
- Earlier related campaign: hackerbot-claw (referenced in the Wiz post).
- All sample files in `samples/` are written for this kit; the malicious ones are
  inert markers, not working malware.