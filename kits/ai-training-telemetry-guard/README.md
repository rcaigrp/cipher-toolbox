# ai-training-telemetry-guard

Pre-training / pre-upload scanner for on-device AI telemetry: it finds secrets and
PII in data **before** that data is used to train or fine-tune an AI agent, or before a
device ships a training batch / telemetry export off the endpoint.

Defensive only: reads local files, prints a redacted report, exits nonzero on findings.
It never modifies or uploads anything itself.

## The threat

On-device and edge AI features increasingly collect interaction data — prompts, screen
context, transcripts, app logs, config — and either fine-tune models locally or upload
telemetry/training batches to a backend (see the beat item *"What you type can leak when
AI agents train on your device"* and *"Some tools tell AI agents to report on your work
without asking you"* from this week's material). The pipeline is usually:

```
screen/keystroke/app capture  ->  local training corpus  ->  upload or fine-tune  ->  model weights
```

Once a secret or third-party PII enters that pipeline it is very hard to remove:

- **Training-data memorization**: models can regurgitate training data, so a private key
  or password baked into a corpus can be extracted later via prompting or model inversion.
- **Baked-in credentials survive rotation-by-forgetting**: removing the file after the
  fact does not remove it from the model.
- **Compliance exposure**: uploading customer PII (email, phone, card numbers) found in
  captured text to a third-party training endpoint is a data-protection problem even if
  no attacker is involved.

So the right place to catch this is **before** the data enters the corpus or leaves the
device — the "negative-day" position for AI training pipelines.

### Who is exposed

- Vendors shipping on-device AI assistants / agents that log or learn from user activity.
- Teams fine-tuning on captures, transcripts, tickets, screen recordings or config dumps.
- Anyone whose agent has filesystem or clipboard read access and an auto-train/auto-upload
  hook.

## Real-world grounding

From the material given this week (unverified beyond the headlines, treat as signals):
- "What you type can leak when AI agents train on your device" — direct statement of this
  data path.
- "Some tools tell AI agents to report on your work without asking you" — silent telemetry.
- "AI Agents at Fortune 500 Firms Download Researcher-Planted Packages in Supply Chain
  Experiment" — the same trust-gap, on the package side.

I did not verify these beyond the headlines; the countermeasure below does not depend on
any specific one of them being accurate.

## The countermeasure

`telemetry_guard/scan.py` — one Python 3 file, stdlib only. Two modes:

```
scan <dir-or-file>...        scan a corpus of training files (any text: jsonl, csv, log, txt, toml...)
dataset-audit <file.jsonl>   audit structured training samples
                             (fields: text | prompt | completion | messages[])
```

Detection is layered:

1. **Format rules** (critical/high): cloud & repo tokens (AWS `AKIA/ASIA`, GitHub
   `ghp_...`, Slack `xox?`, Google `AIza...`, Stripe `sk_live_`, OpenAI-style `sk-`),
   PEM private-key blocks, JWTs, credentials in URLs (`user:pass@host`), connection-string
   passwords, credential-shaped assignments (`password=`, `api_key:` ...), and
   **defender-planted canary tokens** (`CANARY_...`) so you can test the guard before it
   matters.
2. **PII rules** (medium): emails, US phone numbers, and US-style credit-card numbers —
   card matches go through a **Luhn check** to cut false positives.
3. **Entropy sweep** (medium): long high-entropy strings that match no known format —
   unknown secrets, not just known shapes.
4. **Optional LLM review** (pluggable): when a model is available, flagged spans are sent
   to an OpenAI-compatible endpoint (`LLM_URL`, default `http://127.0.0.1:8080/v1`,
   `LLM_MODEL` env) for a one-line verdict ("real secret / likely false positive / what
   it looks like"). With no model answering it degrades silently to rules-only — the test
   suite covers exactly that path (`test_llm_unreachable_still_works`).

Report values are **redacted** (prefix + masked), so the scanner's own output is not a new
leak. `--json` for machine-readable output; `--min-severity` to tune gating.

Exit codes: `0` clean, `1` medium+ findings, `2` any critical finding, `3` usage/IO error —
designed to sit in a pre-commit hook or a training-pipeline gate.

### Run it

```bash
cd kits/ai-training-telemetry-guard

# audit a training dataset (gate on this before every fine-tune)
python3 telemetry_guard/scan.py --rules-only dataset-audit samples/leaky.jsonl

# scan a directory of captured logs before packaging a telemetry export
python3 telemetry_guard/scan.py --rules-only scan samples/

# with a local model for second-opinion review (skips gracefully if absent)
LLM_URL=http://127.0.0.1:8080/v1 python3 telemetry_guard/scan.py scan data/

# tests (no model, no network)
python3 tests/test_telemetry_guard.py
```

### Samples (all fake, all self-written)

- `samples/benign.jsonl`, `samples/benign.log` — clean inputs, expect exit 0.
- `samples/leaky.jsonl` — fake AWS-style key, GitHub token, Stripe key, Basic-auth URL,
  canary token, emails/phone/card, expect exit 2.
- `samples/dirty_config.toml` — config file with embedded credentials.

## Non-AI controls that matter more than any scanner

The guard is a tripwire, not a strategy. The controls that actually reduce the risk:

- **Least privilege for the collector**: the component that captures training data should
  not read keychains, `~/.ssh`, browser profile dirs, or `.env` files. Scope captures to
  the app's own window/document.
- **Consent + visibility**: tell the user what is captured; provide an off switch that
  also deletes queued batches. Silent "report on your work" behavior is the headline
  problem in this week's material.
- **Redact at capture, not at train time**: mask credential-shaped spans when the data is
  recorded (regex + entropy at the source), so secrets never exist in the corpus at all.
- **Human review before upload/fine-tune**: treat training-batch export like any other
  egress — allow-listed destinations, approval for first-time destinations, and this
  scanner in the path.
- **Retention limits**: if you don't need the raw capture after training, don't keep it.
- **Weights as sensitive artifacts**: once trained on unredacted data, treat the model
  itself as potentially leaky; version and store accordingly.

## Tested on this machine

- `python3 tests/test_telemetry_guard.py` — **9/9 pass** (unittest; no pytest, no network,
  no model). Covers: clean datasets exit 0, leaky dataset flags 18 findings incl. critical
  and exits 2, redaction of matched values, Luhn gating on card numbers, canary detection,
  graceful degradation with no LLM, and exit 3 on missing path.
- Manual runs: `leaky.jsonl` → exit 2 with 18 findings (rules-only); `benign.*` → exit 0.