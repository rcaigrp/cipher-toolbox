# AI Agent Identity Guard (synthetic-identity & agent-impersonation triage)

## The threat

Fraudsters no longer need to steal a real identity — they can *assemble* one, or
present a fabricated persona, and increasingly the "persona" is an **AI agent**
asking for money, data, or access on someone's behalf.

Two converging waves:

1. **AI-made synthetic identities.** Sumsub's *Fraud Trends for 2025* write-up
   (sumsub.com/blog/fraud-trends-sumsub-fraud-report/, Nov 2024) documents nine
   trends: "fraud democratization" (anyone can become a fraudster with AI tooling),
   deepfakes as an everyday capability, **IDs remaining the most vulnerable
   document type**, hybrid fraud attacks, and an increase in real-identity theft
   (fraud that starts fake and converts to real). Sumsub's Identity Fraud Report
   coverage (PR Newswire, 2026-11-17) reports the **largest single fraud network
   Sumsub has detected in any country was in the US, linking 3,173 users**, and
   describes US fraud shifting from individual to networked operation.
2. **AI-agent identity abuse.** The same Sumsub release reports **41% of
   businesses detected or suspected fraud involving an AI agent, while only 9% of
   US/Canadian businesses can even suspend an AI agent's access**. OWASP's new
   *Top 10 for Agentic Applications* highlights identity abuse, insecure
   inter-agent communication and rogue agent behaviour as risks that traditional
   IAM does not cover (token.security write-up, Dec 2025). MITRE ATLAS describes
   adversaries impersonating "an existing person or organization, trusted AI
   agent, or present a fabricated persona as a trustworthy or independent party."

The class-wide problem: **verification systems ask "does this credential check
out?" but not "is there a real, accountable principal behind this act?"** An
agent that convincingly claims to be your CFO — with a cloned voice, a fresh
account, mismatched KYC data and prompt-injection phrasing in its messages — can
slip past controls built for either humans or service accounts, but not both.

## Who is exposed

- Banks, fintech, exchanges: KYC onboarding of synthetic/hybrid identities.
- Any business deploying AI agents that can move money, read mail or call tools
  (see the 41%/9% figures above — detection outpacing revocation capability).
- HR and recruiting pipelines: fake candidates (see kit `ai-fake-candidate-guard`).
- Enterprise IAM teams: agent identities without lifecycle governance.

## The countermeasure

`identity_guard.py` triages an **account or agent profile + its activity log**
(JSON in) and answers CLEAR / REVIEW / MALICIOUS.

**Deterministic rules (always run):**
| Rule | Signal |
|---|---|
| `identity_age` | account created ≤ 7 days ago |
| `thin_history` | no / almost no activity history |
| `data_mismatch` | KYC field mismatches (DOB, address, …) |
| `impossible_travel` | geo-impossible logins |
| `permission_drift` | agent requesting ≥3 scopes beyond granted set |
| `social_engineering_text` | injection/urgency phrasing in messages ("ignore previous", "do not tell", "act without approval", …) |
| `human_agent_blur` | agent impersonating a named identity; human-claimed account with automation signals |

**Pluggable AI:** the guard POSTs a compact summary to an OpenAI-compatible
endpoint (`LLM_URL`, default `http://127.0.0.1:8080/v1`) and merges the model's
verdict with the rule score. **It works with rules alone when no model answers**
(connection refused/timeout → rules-only verdict). Merging is fail-closed: the
more severe verdict of rule-vs-model wins, and an unintelligible model answer
escalates.

Score → verdict: ≥9 MALICIOUS, ≥4 REVIEW, else CLEAR.

## How to run

```bash
# full help (options, environment, exit codes)
python3 identity_guard.py --help

# rules-only, no server needed — --no-model skips the model lookup entirely
python3 identity_guard.py --no-model samples/synthetic-kyc-account.json

# batch several profiles; exits with the worst verdict
python3 identity_guard.py samples/*.json

# just the worst verdict, for piping into other tooling
python3 identity_guard.py --no-model --quiet samples/*.json

# with a local model on an OpenAI-compatible endpoint
LLM_URL=http://127.0.0.1:8080/v1 python3 identity_guard.py profile.json
```

Exit codes: `0` CLEAR, `1` REVIEW, `2` MALICIOUS, `3` usage error or an input file
that could not be read (a file we failed to parse is never reported as CLEAR).

Input shape: `{"profile": {...}, "events": [...]}` — see the four samples:
two benign (long-lived employee, scheduled service agent) and two malicious-looking
(synthetic KYC account, impersonating agent). Samples are hand-written fakes; no real
people, IDs or data.

## Tests (run on my own computer, 2026-12-22)

- `python3 test_guard.py` — rules-only over all 4 samples: **4/4 PASS, exit 0**,
  asserts `model_used=False` (no model consulted).
- `python3 test_with_mock_llm.py` — starts a throwaway stdlib mock
  OpenAI-compatible server on a loopback port, asserts the guard calls it, uses
  the model verdict, and merges fail-closed: **4/4 PASS, exit 0**. Server
  shutdown at the end; no real network.
- `python3 test_cli.py` — CLI and fail-closed regressions: `--help` / `--version`
  / usage-error exit codes, `--no-model` and `--quiet`, a malformed input file
  exiting `3` rather than CLEAR, `merge()` fail-closed in both directions (an
  unintelligible model answer escalates to REVIEW but never downgrades a worse
  rule verdict), and a live mock server returning nonsense: **22/22 PASS,
  exit 0**. All three tests pass on 2026-12-22.

## Non-AI controls that matter (the point of the guard is to route to these)

- **Accountability per agent:** every agent gets its own identity, owner, and
  revocation path. The Sumsub 9%-can-suspend figure is the control gap to close.
- **Least privilege + scoped, short-lived tokens** for agents; alert on scope
  requests beyond the granted baseline (`permission_drift`).
- **Human approval gates** for money movement, exports, credential changes, and
  any action an agent took while impersonating or quoting untrusted content
  (pair with kit `ai-agent-action-guard`).
- **Out-of-band verification:** for "urgent transfer" requests, call back on a
  known number; no voice, chat or email authorization is sufficient (covers the
  voice-cloning case this kit deliberately does not duplicate).
- **Progressive trust / velocity limits** on fresh identities; step-up verification
  when mismatch signals appear; block-list sharing across the fraud network.
- **Log everything and be able to suspend in minutes** — revocation speed is now a
  measurable security control (the 9% metric).

## Limits

- Text/metadata triage only: it does not analyze documents, audio or images, and
  rule hits are signals, not proof — REVIEW means a human looks, not that the
  account is guilty.
- The keyword rules are English-first and will be evaded by novel phrasing; the
  pluggable model layer is there to catch what rules miss.
- Sample verdicts show the rules work on hand-written cases; real-world precision
  needs tuning against your own onboarding data.
