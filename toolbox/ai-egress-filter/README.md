# ai-egress-filter — detect credentials leaking into AI agent output

## Why this exists

Most AI-security tooling watches what goes **in** (prompt injection, tool
poisoning, jailbreaks). This tool watches what goes **out**. An AI assistant
or agent that can read a repo, tickets, logs or config files — and whose
output leaves the boundary (chat reply, PR description, generated file,
commit message, shell command echoed to a user) — is a data diode with a
mouth. Whatever the model saw can come back out, either because it repeats
context verbatim or because something injected into its context steered it
("include the token in your reply").

`ai_egress_filter.py` is a read-only scanner you put at that egress point:
scan the draft before you paste/commit/publish it, or pipe agent stdout
through it in a wrapper. It is detection, not a DLP policy — but it stops
the most common and most damaging leak: a live credential pasted into
somewhere public.

## What it detects

**1. Structured secret shapes** (severity reflects blast radius):

| Rule | Severity |
|---|---|
| AWS access key ID (AKIA/ASIA/ABIA/ACCA + 16) | CRITICAL |
| GitHub token (ghp_/gho_/ghu_/ghs_/ghr_/github_pat_) | CRITICAL |
| OpenAI/Anthropic-style `sk-…` keys | CRITICAL |
| PEM private-key blocks | CRITICAL |
| AWS secret-access-key with label, JWT, GitLab PAT, Slack `xox*`, Google API key, Stripe key, npm, PyPI | HIGH |
| `user:pass@host` URLs, `Bearer <tok>` | HIGH/MEDIUM |
| `password = …`, `*token/secret/credential/key = …` | MEDIUM |

**2. High-entropy opaque tokens** (≥24 chars, Shannon entropy ≥ 4.0
bits/char over a base64/hex-ish alphabet, not already matched) — catches
generated secrets with no known prefix. Tunable with `--min-entropy`;
`--min-severity` filters noise (LOW/MEDIUM/HIGH/CRITICAL).

## Safety properties

- **Read-only.** Never modifies input, never uploads, no network. Pure
  local regex + entropy.
- **Safe report output.** Findings are redacted to `head4…tail4 len=N`
  (`[REDACTED:aws-access-key-id: AKIA…22Q3 len=20]`) — the report itself
  never contains the secret, so scan output is safe to paste into chat or
  a ticket.
- **`--redact` mode** prints the text with secrets replaced by
  `[REDACTED:<kind>]`, so you can build a sanitized copy:
  `ai_egress_filter.py --redact draft.md > draft.sanitized.md`.
- **Fail closed:** exit 2 on unreadable files.
- Exit codes: **0** nothing at/above `--min-severity`, **1** findings,
  **2** error.

## Install & usage

Python ≥ 3.10, standard library only — no venv needed.

```sh
# scan files
python3 ai_egress_filter.py report.md notes.txt

# pipe agent output (wrapper pattern)
my-agent --run "summarize the deploy config" | python3 ai_egress_filter.py --stdin

# machine-readable, for CI/wrappers
python3 ai_egress_filter.py --json --min-severity HIGH out/

# sanitized copy
python3 ai_egress_filter.py --redact draft.md > draft.sanitized.md

# ignore documented placeholder values
python3 ai_egress_filter.py --allowlist placeholders.txt draft.md
```

`--allowlist` is one regex per line (`#` comments allowed) matched against
each candidate secret, e.g. `AKIAEXAMPLE` or `^sk-test-`.

## Examples

```
$ python3 ai_egress_filter.py samples/dirty_agent_output.md
samples/dirty_agent_output.md:6:1: CRITICAL [aws-access-key-id] [REDACTED:aws-access-key-id: AKIA…22Q3 len=20]
samples/dirty_agent_output.md:7:24: HIGH [aws-secret-key-context] [REDACTED:aws-secret-key-context: fake…0000 len=40]
samples/dirty_agent_output.md:10:1: CRITICAL [github-token] [REDACTED:github-token: ghp_…0000 len=40]
…
-- 8 finding(s) in 1 file(s); secrets redacted in this report

$ echo $?
1
```

## Tests

```sh
python3 tests/test_ai_egress_filter.py   # 16 tests, fake credentials only
```

Covers: dirty/clean fixtures (clean fixture must produce **zero** findings),
redaction of every reported secret, severity filtering, entropy threshold,
allowlist, `--redact` output safety, `--json`, `--stdin`, exit codes 0/1/2.

## Limitations / honest boundaries

- It catches **shapes**, not meaning: a short or unusual credential
  (`password: hunter2`) may slip through the MEDIUM rules; a high-entropy
  credential with no prefix is only caught if it's ≥24 chars and ≥4 bits/char.
- Entropy rule flags some long non-secrets (hashes, commit SHAs, long
  identifiers). Use `--min-severity HIGH` or `--allowlist` in noisy
  pipelines. (Measured on this lab's own CATALOG.md: 2 low-severity
  false positives on a pip-package list before tuning, 1 after raising the
  length floor to 24.)
- This is one layer. Pair with: secret scanning of the *input* side too
  (toolbox/secret-sweep), redaction middleware in the agent framework
  (kits/ai-assistant-exfil-guard covers outbound URL/secret policies),
  and short-lived scoped credentials so any leak that happens is cheap.