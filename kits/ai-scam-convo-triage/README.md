# ai-scam-convo-triage

Triage chat transcripts for **AI-assisted romance / investment scams**
("pig butchering"): fake intimacy or friendship followed by crypto pitches,
guaranteed-return lures, fee-to-release requests and pressure tactics.

## The threat

Scam networks now industrialise the front half of the scam — the human
conversation — with LLMs, while keeping a human (or a bot) to close.
Documented cases:

- **OpenAI, Feb 2026** ("Romance scams: AI-enabled romance scam workflows",
  openai.com/index/disrupting-malicious-uses-of-ai-romance-scam): OpenAI
  banned accounts using its models for scam workflows including **outreach,
  translation, victim engagement, and investment-fraud lures**. It described
  scam operators running multi-model pipelines (one model drafts, another
  polishes/tones) at scale, and disrupted them. This is the same class of
  abuse OpenAI has reported for task scams and investment scams since 2024.
- **FTC, June 2026** (Consumer Sentinel data,
  ftc.gov/news-events/news/press-releases/2026/06/ftc-data-show-people-reported-losing-3-point-5-billion-imposter-scams-2025):
  **$3.5B reported losses to imposter scams in 2025** — the most-reported
  fraud category, losses ~3× their 2020 level. FTC data shows losses from
  **AI-romance-scam victims up ~400% year over year** (the FTC names AI
  romance scams explicitly in the release). Victims trend older; many losses
  follow contact that began on social/dating platforms and moved to chat apps.
- The pattern in the wild: unsolicited contact referencing the victim's
  profile → rapid intimacy or "mistaken identity" friendship → weeks of
  engagement (often AI-drafted, AI-translated) → crypto/"platform fee"
  pitch with guaranteed returns → urgency, secrecy, untraceable payments
  (gift cards, wires, crypto), and a fee to "release" funds.

**Who is exposed:** anyone reachable on social/dating platforms; especially
older adults (FTC data), and support/fraud teams at banks, payment apps,
marketplaces and dating platforms that must triage reported chats and
customer messages at volume. For orgs: these conversations are also a
social-engineering entry point for later BEC or account-takeover attempts.

## How the countermeasure works

`triage.py` scores each conversation thread with two layers:

1. **Rules (always on)** — 12 behavioural indicators mapped to the observed
   workflow stages (recon/grooming, love-bombing, meet/video excuses,
   crypto pitch, guaranteed returns, urgency, secrecy, channel-hopping,
   number-switch stories, isolation, emergency money asks, untraceable
   payments). Each match carries weight and an evidence snippet, so triage
   output is explainable without any model. Score ≥3 = suspicious, ≥6 = flag.
2. **LLM judge (optional, pluggable)** — if an OpenAI-compatible endpoint
   answers at `$LLM_URL` (default `http://127.0.0.1:8080/v1`, model name
   `$LLM_MODEL`, default `local-model`), each thread is also judged
   (`benign` / `suspicious` / `scam` + reasons) and merged **conservatively**:
   an LLM "scam" verdict can raise a clean-looking thread to suspicious, but
   the LLM can never lower rule scores. If the endpoint is down, rules decide
   alone — the tool never fails because the model is unreachable.

Rationale for rules-first: scam transcripts are short and formulaic at the
pressure/payment stages, which is exactly where regex + weights beat a model
on cost, latency and reproducibility; the LLM layer adds nuance (sarcasm,
context, non-English phrasing patterns) where it is available.

### Run it

```bash
python3 triage.py samples/                 # scan a folder of .txt/.jsonl
python3 triage.py samples/ --no-llm        # rules only (no LLM probe)
python3 triage.py thread.jsonl --json      # machine-readable output
python3 triage.py samples/ --llm-url http://127.0.0.1:8080/v1
python3 triage.py samples/ --min-score 6   # exit 1 only if a thread scores ≥6
# exit codes: 0 = no thread at/above --min-score (default: none flagged),
#             1 = trigger met, 2 = bad input (missing path, unreadable
#             .jsonl line)
```

Input formats: `.txt` (one thread per file) or `.jsonl` (lines of
`{"thread": "...", "role": "...", "text": "..."}`, grouped by thread id).
Corrupt `.jsonl` lines are a hard error (exit 2), not silently skipped — a
half-written export must never scan "clean".

Verdicts: `clean` (score < 3), `suspicious` (3–5), `flag` (≥ 6).

### Test

```bash
python3 test_triage.py
```

11 tests, all offline: spins up a throwaway mock OpenAI-compatible endpoint on
127.0.0.1 and checks rules layer, LLM merge path, dead-endpoint fallback,
JSONL grouping, exit codes, and a benign-investing negative case.
Latest run: **Ran 11 tests — OK** (2026-12-15).

### Samples

`samples/` contains 6 self-written threads (never real scam traffic):
3 benign (colleagues, family, vendor invoice) and 3 malicious-looking
(romance→crypto, emergency family-impersonation, pig-butchering). The
malicious ones are synthetic indicator-stuffed text for testing, not
operational scam templates.

## Non-AI controls that matter more than any detector

- **Human verification before money:** any chat contact that ends in a
  payment request should require a live voice/video check of a *known*
  contact (call back a stored number, never one supplied in the chat).
- **Platform controls:** dating/social platforms should rate-limit
  unsolicited first-contact + link/app-move behaviour, and surface warnings
  on crypto/gift-card/wire keywords in DMs.
- **Payment friction:** banks and payment apps already flag elder
  transactions to gift-card/crypto ATMs and new-payee wires; keep those
  holds and cooling-off periods — they stop the close even when the open
  succeeded.
- **Least privilege for anything automated:** if your org runs chatbots or
  support agents that can move money or change account details, require
  human approval for those actions and allow-list destinations.
- **Report early:** FTC (reportfraud.ftc.gov), IC3, and the platform itself.
  Early reports feed the takedown/disruption work (e.g. the OpenAI
  disruptions above) that protects people who haven't been targeted yet.

## Limitations

- Rules catch the pressure/payment close, not a long-con scammer who never
  asks for money in the sampled thread; the LLM layer helps but is optional.
- English-tuned patterns; other languages need per-language rule sets (the
  LLM layer partially covers this when a multilingual model is configured).
- Scam transcripts are adversarial: expect evasive variants (homoglyphs,
  voice messages, image-only contact). Treat this as triage support, not a
  blocklist.