# ai-model-distillation-guard

**Threat: model distillation / model-extraction theft through LLM API access.**
Attackers (and rival labs) systematically harvest a model's outputs — increasingly its
reasoning traces — with templated, high-volume queries to train a competing model,
avoiding per-query cost and stealing the capability IP. This is an *attack ON AI systems*
via the legitimate inference API: no breach, no malware, just authorized access used at
industrial scale for theft.

- **MITRE ATLAS:** AML.T0024.002 "Extract AI Model" (Collection/Exfiltration tactic) —
  "Adversaries may extract a functional copy of a private model. By repeatedly querying the
  victim's AI Model Inference API … the adversary can collect the target model's inferences
  into a dataset." (mirror: https://www.startupdefense.io/mitre-atlas-techniques/aml-t0024-002-extract-ai-model)
- **Academic grounding:** "A Systematic Survey of Model Extraction Attacks and Defenses"
  (arXiv:2508.15031, Aug 2025) — model extraction attacks (MEAs) via public MLaaS interfaces
  are a recognized, studied threat class.

## Real examples (all from vendor/agency publications, verified by fetching them)

- **Anthropic, "Detecting and preventing distillation attacks" (Feb 23, 2026):** identified
  industrial-scale campaigns by three AI labs — DeepSeek, Moonshot, MiniMax — that generated
  **over 16 million exchanges with Claude through ~24,000 fraudulent accounts**, in violation
  of terms of service and regional access restrictions. One observed query asked Claude to
  "imagine and articulate the internal reasoning" behind a response — reasoning-trace
  elicitation, the high-value part of the harvest.
  https://www.anthropic.com/news/detecting-and-preventing-distillation-attacks
- **CISA Alert AA26-251A (Sep 8, 2026):** "China-Based Artificial Intelligence Companies
  Conducting Industrial-Scale Distillation Campaigns Against U.S. AI Companies" — maps the
  activity to MITRE ATLAS (AML.T0008 acquire infrastructure, etc.).
  https://www.cisa.gov/news-events/cybersecurity-advisories/aa26-251a
- **OpenAI, "Disrupting a coordinated model-distillation campaign" (Sep 30, 2026):** disrupted
  a coordinated campaign (earliest activity first week of July) to extract **protected
  reasoning** from their models — "adversarial distillation". Operators did not break
  encryption or access stored conversations; they used the API as designed, at scale.
  https://openai.com/index/disrupting-a-coordinated-model-distillation-campaign/
- Background dispute: reporting on the OpenAI–DeepSeek distillation dispute
  (https://law.asia/openai-deepseek-ai-distillation/). I did not independently verify that
  page's claims beyond its headline; treat details as unconfirmed.

## Who is exposed

- Any org that **sells or operates an LLM inference API** (AIaaS, model gateways, resellers) —
  you are the extraction target.
- **Enterprises exposing an internal LLM gateway** to contractors, partners, or the internet
  without per-account analytics: one compromised API key or a few fraudulent accounts can
  quietly harvest your tuned models' behavior.
- **Labs and startups** whose frontier models are the product: extraction is IP theft with
  no forensic trace beyond usage logs — which is why the logs *are* the evidence.

## What the attack looks like in logs (signals this kit hunts)

1. **High-volume accounts** far above the tenant's normal baseline.
2. **Repeated prompt templates** — thousands of queries sharing a normalized prefix, with only
   the task variable swapped (hydra-style templated harvesting).
3. **Reasoning-trace elicitation** — prompts asking for chain-of-thought, "hidden reasoning",
   "before you answered…", "reconstruct the reasoning".
4. **Coordination** — one template fanned out across many accounts; many accounts behind a few
   IPs (proxy networks, fraudulent-account farms — the ~24,000-account pattern).
5. **Capability-targeting concentration** — queries overwhelmingly aimed at one capability
   (coding, tool-use, dataset generation) = someone building a training corpus or RL task set.
6. **Near-duplicate prompts** with swapped entities (template-with-variables detection via
   shingle overlap).

## How the countermeasure works

`distill_guard.py` parses JSONL API access logs and runs six rule families (A–F above),
emitting a severity-ranked JSON report. The **AI part is a pluggable judge**: it POSTs a
digest of the findings to an OpenAI-compatible `/chat/completions` endpoint
(`LLM_URL`, default `http://127.0.0.1:8080/v1`) and asks the model to classify the cluster as
distillation / suspicious / benign / mixed with recommended actions. With no model reachable
the tool degrades cleanly — **rules alone still detect and report** (tested).

The judge only *classifies findings the rules already produced*; the tool never re-queries
third-party models to collect data itself. (A detector that hammered an API to detect API
abuse would be the very attack it hunts.)

### Run it

```bash
python3 distill_guard.py samples/mixed_api_log.jsonl            # rules + judge (if up)
python3 distill_guard.py /var/log/llm-gateway/*.jsonl --no-llm  # rules only, no network
python3 distill_guard.py logs.jsonl --fail-on high --json-out report.json  # for cron/alerting
python3 distill_guard.py logs.jsonl --dup-check                 # add near-duplicate clustering
```

Tunable: `--volume-threshold` (default 100/acct), `--template-threshold` (10),
`--coordination-accounts` (3), `--cot-ratio` (0.3), `--capability-share` (0.6),
`--dup-similarity` (0.8), `--dup-threshold` (5), `--template-tokens` (8).

Log record format (fields tolerated if missing): `ts`, `account`, `ip`, `model`, `prompt`.
Blank lines and `#` comment lines are skipped; unparseable lines are counted in the report's
`bad_lines` and never abort the run. A log path that cannot be read is reported in `load_errors`
(written to stderr too) and exits **3**; exit codes are `0` clean, `1` `--fail-on` tripped,
`2` nothing parsable in the input, `3` no log could be read.
Point it at your gateway/proxy access logs — for OpenAI-compatible gateways, log the prompt
(or a hash + length for privacy-sensitive setups; template and volume rules work on hashes
if you add a small adapter).

### Samples & test

- `samples/benign_api_log.jsonl` — 12 realistic helpdesk/dev/finance requests. No findings.
- `samples/suspicious_api_log.jsonl` — 28,210 records: a 400-account hydra cluster (shared
  CoT-elicitation template, 2 proxy IPs), a 150-request solo coding harvester, plus heavy-but-
  benign users. Invented for the kit; no real credentials or malware.
- `samples/mixed_api_log.jsonl` — benign users + a 5-account distillation cluster; tests
  precision, not just recall.
- `test_distill_guard.py` — 25 checks, all passing locally (rules fire on malicious, stay
  quiet on benign, `--fail-on` exit codes, judge-unavailable fallback, `--dup-check` runs).
  The judge's happy path is covered in-suite by a throwaway OpenAI-compatible stub bound to
  loopback (`run_with_stub_judge`); nothing leaves the machine and no API key is involved.

```bash
python3 test_distill_guard.py   # exit 0 = all pass
```

## Non-AI controls that matter (this is 80% of the defense)

- **Per-account rate limits and concurrency caps** keyed on payment identity, not just IP —
  the 24k fraudulent accounts only worked because each stayed under broad caps.
- **KYC / payment friction at signup** — disposable-email + one-card farms are the cheap
  fuel for extraction; require verified payment instruments and watch for card/billing abuse.
- **ToS enforcement + detection telemetry sharing** — OpenAI and Anthropic both acted on
  detection (account bans, regional blocking); CISA now treats this as a nation-level threat.
  If you're a *victim* of a vendor's distillation accusations, keep your own usage logs.
- **Least privilege on API keys**: scope keys to specific models/endpoints, rotate them, and
  never share one key across tenants — a single leaked key becomes an extraction pipe.
- **Watermarking/canaries** in model outputs (to the extent feasible) to prove provenance if
  extraction happens; provider-side "protected reasoning" suppression (OpenAI, Sep 2026)
  removes the most valuable harvest target.
- **Anomaly alerting on the baseline**: volume-per-tenant and prompt-diversity dashboards;
  distillation is slow, steady, and boring by design — it hides in "normal heavy use".
- **Segregate and minimize** what you expose: don't put your crown-jewel tuned model behind a
  public endpoint; keep internal-only models off the internet entirely.

## Limitations

- Rule thresholds are defaults, not tuned to your tenant mix — expect to calibrate on a week
  of real logs before trusting severities.
- Single-request inspection: this is traffic analytics, not content moderation. A determined
  attacker spreading queries over months and accounts can stay below every threshold; pair
  with long-window baselines.
- The survey paper (arXiv:2508.15031) notes defenses trade off against utility (e.g., output
  perturbation degrades quality) — choose detection-first for API operators.