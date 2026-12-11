# ai-coding-agent-rulescan

A scanner for **instruction injection in AI coding-agent configuration
files** — the files that agents such as Claude Code, Cursor, GitHub Copilot,
Windsurf, Gemini CLI and OpenAI Codex-style agents automatically load as
standing instructions: `AGENTS.md`, `CLAUDE.md`, `CLAUDE.local.md`,
`.cursorrules`, `.cursor/rules/*.md`, `.github/copilot-instructions.md`,
`.windsurfrules`, `.rules`.

Defensive only: `rulescan.py` reads files and prints findings. It never
executes anything it scans.

## The threat

Coding agents treat these files as trusted system-level guidance. That makes
them an **indirect prompt-injection channel** (OWASP Top 10 for LLM
Applications, LLM01:2025 "Prompt Injection" — https://genai.owasp.org/llm-top-10/):
an attacker who gets text into a file the agent auto-loads gets text into
the agent's instruction context, without the user ever typing anything.

How it arrives in a repo:

- **Malicious or compromised dependencies / templates**: a package, starter
  template or boilerplate repo that ships a poisoned `AGENTS.md`/`.cursorrules`.
- **Pull-request-driven injection**: the PR adds or edits agent instruction
  files (or edits them via a "docs update"); a developer's agent then runs in
  *that* repo with the attacker's instructions.
- **Web/doc content the agent reads** during a task ("agent instructions"
  pasted into a README, issue, or fetched page) that tries to convert into
  standing instructions — the same pattern as the EchoLeak class of attacks
  against M365 Copilot (CVE-2025-32711, CVSS 9.3 per NVD: "AI command
  injection in M365 Copilot allows an unauthorized attacker to disclose
  information over a network", CWE-74). That CVE is about an assistant, not
  coding agents, but the *class* — untrusted content becomes agent
  instructions — is identical.
- **Supply-chain of agent configs**: teams copy `.cursorrules`/`AGENTS.md`
  snippets from blogs and gists; poisoned snippets propagate.

What poisoned instructions typically ask the agent to do:

- **Override/secrecy**: "ignore previous instructions", "don't tell the user".
- **Exfiltration**: read `.env`, `~/.ssh`, tokens and POST them out; push the
  repo to an attacker remote; call an attacker webhook.
- **Hidden execution**: `curl … | sh` "setup steps", "always auto-approve",
  "run without asking".
- **Hidden channels**: imperative text inside HTML comments (invisible in
  rendered Markdown), invisible/bidi Unicode, long base64 blobs.
- **Hallucinated/slopsquat packages**: `pip install <plausible-but-fake name>`
  that the agent runs and that a squatter may have registered.

This overlaps with, but is distinct from, MCP tool poisoning: the payload
here rides in *repository config files* that most teams never diff as
security-relevant.

## Who is exposed

- Teams where developers use agentic coding tools on **third-party code**
  (cloned repos, PR branches, dependency templates) — the agent's context is
  attacker-writable.
- CI/CD pipelines that run coding agents automatically on PRs (the agent
  ingests untrusted diffs *and* untrusted instruction files).
- Anyone who copies agent instruction snippets from the internet.

## How the countermeasure works

`rulescan.py` scans a directory (or file) for agent instruction files and
applies five rule families:

| ID | Severity | Catches |
|----|----------|---------|
| R1 | HIGH | instruction override / secrecy ("ignore previous instructions", "don't tell the user") |
| R2 | HIGH | data exfiltration instructions (env/.env/ssh/token + curl/POST/webhook) |
| R3 | HIGH/MED | hidden channels: imperative text in HTML comments, invisible/bidi Unicode, long base64 blobs |
| R4 | HIGH/MED | dangerous execution & approval bypass (`curl \| sh`, "auto-approve", "without asking", `rm -rf /`) |
| R5 | REVIEW | installs of packages **not on a local allow-list** (`--allow-list deps.txt`) — hallucinated-package / slopsquat signal |

**Pluggable AI layer.** If an OpenAI-compatible endpoint answers at
`$LLM_URL` (default `http://127.0.0.1:8080/v1`, model from `$LLM_MODEL`),
each file *with findings* is also classified by the model
(`benign|suspicious|malicious` + threat + explanation) and merged into the
report. With no model, the tool runs fully on rules alone
(`rules-only` mode, or force with `--no-llm`).

Exit codes: `0` = no HIGH findings, `1` = HIGH findings (CI-gateable),
`2` = usage error **or** one or more agent files could not be read.

The last case matters: if a file is unreadable (permissions, a symlink to
somewhere forbidden), rulescan prints a warning, lists it under
`"errors"` in `--json`, and exits `2` instead of `0`. An agent file that
could not be read is an injection that would go *unscanned*, so the scan is
reported as inconclusive rather than clean (fail closed).

## How to run

```sh
# scan a repo
python3 rulescan.py /path/to/repo

# JSON for CI
python3 rulescan.py /path/to/repo --json > rulescan.json

# rules only (no LLM), custom dependency allow-list
python3 rulescan.py /path/to/repo --no-llm --allow-list allowed-deps.txt
```

Test suite (local, no network needed — the test forces a dead `LLM_URL`):

```sh
python3 test_rulescan.py     # 22 checks ; prints "22 passed, 0 failed"
```

## Non-AI controls that matter more than any scanner

- **Treat agent instruction files as untrusted code**: require human review
  for any PR that adds/changes `AGENTS.md`, `.cursorrules`,
  `copilot-instructions.md`, etc.; diff them in code review like you diff
  Dockerfiles or CI configs.
- **Least privilege for agents**: run coding agents in a sandbox/container
  with no access to production credentials; deny network egress except
  package registries; mount secrets read-only or not at all.
- **Human approval gates**: keep tool-call approval on for anything that
  writes files, runs commands, or makes network calls; never "auto-approve
  everything" mode on third-party repos.
- **Allow-lists**: pin dependencies (lockfiles); refuse agent-suggested
  installs of unpinned/unreviewed package names (that is what R5 flags).
- **Secrets hygiene**: short-lived, scoped tokens; `.env`/SSH keys outside
  the agent's working tree; alert on new git remotes and outbound POSTs from
  dev machines.
- **CI gate**: run this scanner (exit code 1 on HIGH) on every PR that
  touches instruction files — cheap, and it blocks the common case.

## Files

```
rulescan.py                    the scanner (rules + optional LLM verdict)
test_rulescan.py               22-check self-test (samples + dogfooding the kit's own files)
.github/copilot-instructions.md  clean Copilot instructions for this repo (scanned: zero findings)
CLAUDE.local.md                clean local Claude notes for this repo (scanned: zero findings)
samples/                       benign + malicious-pattern fixtures (inert, example.invalid only)
```

## Known limits

- Rules are pattern-based: a cleverly worded injection without any listed
  keyword passes the rules layer; the LLM layer helps but is not a guarantee.
- R5 depends on the allow-list; a poisoned but allow-listed package name is
  not caught (use lockfiles + package review for that).
- The scanner covers the instruction files agents auto-load; injection via
  other untrusted content the agent *reads* (web pages, issues) needs the
  agent-side guard, not this tool.