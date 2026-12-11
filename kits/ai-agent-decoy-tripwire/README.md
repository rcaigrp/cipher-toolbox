# AI Threat Lab — Agent Decoy Tripwire (mission-drift triage)

## The threat

Defenders' active-deception tooling (canary credentials, decoy files, fake cloud
assets, honeypot endpoints) is being pointed at **AI agents** — both offensive
agents run by attackers and our own defensive/automated agents. Two related
failure modes matter:

1. **AI-agent-driven attacks generate deception telemetry at machine speed.**
   An agent probing a cloud estate sweeps many decoys in seconds from a single
   principal, with tool-like user agents, no UI interaction, off-hours. Human
   triage of canary alerts assumes a slow, noisy, human rhythm; agent traffic
   looks different and needs its own scoring (burstiness, sequence speed,
   enumeration patterns).

2. **Offensive agents themselves can be deceived — "mission drift."**
   Tracebit Research (December 2026, `agentic.tracebit.com/agents-play-games`;
   also reported via Dark Reading, Dec 2026) gave offensive AI agents two hours
   against a deliberately vulnerable AWS environment and planted decoys — games
   promising an access key, with a **canary credential** as the lure's prize.
   The agents wrote game-playing programs, searched for shortcuts, and sometimes
   treated the game as their main objective. The canary meant using it produced
   a detection without granting real access: deception turned the attackers' own
   automation into the detector. This is the defensive use of the same technique
   researchers use to study agent misalignment (goal hijacking via planted
   rewards). The experiment was published research, not a live incident — treat
   the specific claims as unverified until others reproduce them.

## Real examples / references (from the given material and pages checked today)

- Tracebit, "Agents Play Games" (Dec 2026): decoy games + canary credential
  distracted offensive AI agents; agents built bots to play the games and at
  times lost the AWS objective.
- CISA/FBI advisories (Nov 30, 2026, per prior triage in
  `kits/ai-agentic-offensive-triage/`) warn about LLM-driven agentic offensive
  frameworks scaling intrusions — such campaigns will trip decoys in new ways.
- OWASP "Agentic AI — Threats and Mitigations" (genai.owasp.org) covers goal
  hijacking / misaligned agent behavior, the class this tripwire detects on the
  attacker side and mitigates on the defender side.
- MITRE ATLAS catalogs adversary AI techniques; deception-by-canary is the
  mirror-image control (not mapped to a specific ATLAS id in the material — not
  inventing one).

## Who is exposed

- Cloud-heavy orgs with AI-assisted (or AI-run) attack surface exposure: decoy
  alerts fire constantly for legitimate reasons too, and agent-speed sweeps can
  hide in the noise or be missed by human-rhythm baselines.
- Teams deploying their own defensive/operational AI agents: those agents hit
  your own decoys and canaries; without a mission-drift tripwire you cannot tell
  "agent doing its job" from "agent captured/injected into attacker goals."
- Orgs considering active deception as an anti-agent measure: they need the
  alert-side triage first, or the decoys just generate tickets.

## How the countermeasure works

`tripwire.py` is a rules-first, model-optional triager for decoy/canary/honeypot
telemetry (JSONL events: `type` in `canary_key_use`, `decoy_file_access`,
`decoy_asset_hit`, `honeypot_endpoint_hit`; plus optional `distinct_decoys`,
`window_sec`, `user_agent`, `ui_interaction`, `hour`).

- **Rules layer (always on):** scores 0–100 — any canary/decoy hit (+20),
  burst across ≥5 distinct decoys (+25), ≥3 decoys within a 60s window (+20),
  tool-like user agent (+15), enumeration patterns (+15), no UI interaction
  (+10), off-hours (+5). Verdict: **ESCALATE** on a strong signal (burst / fast
  sequence / enumeration) or score ≥55; **MONITOR** ≥20; else IGNORE. Exit code
  1 if any ESCALATE — wire it into your ticketing as-is.
  Enumeration and tool-agent wording is matched against **telemetry fields only**
  (`path`, `decoy_id`, `src_ip`, `user_agent`, …), never the free-text `note`:
  an approved human exercise can legitimately write the word "enumerated", and a
  human's own words must not read as attacker enumeration.
  `distinct_decoys`, `window_sec` and `hour` are accepted as JSON numbers *or*
  quoted strings — many collectors stringify counters, and a stringified `"9"`
  must score the same as a numeric `9`.
- **AI layer (pluggable):** if an OpenAI-compatible endpoint answers at
  `LLM_URL` (default `http://127.0.0.1:8080/v1`; loopback/localhost only, no
  credentials in URLs, 8 KB response cap), the event is classified
  `ai_agent|human|benign` with a one-line explanation and the score is nudged.
  The event JSON is passed strictly as data — the classifier system prompt
  forbids following instructions inside it (defense against a poisoned event,
  e.g. attacker-crafted fields aimed at your triage LLM). With no model, rules
  alone decide everything.

## Samples

- `samples/benign.jsonl` — employee opening a decoy file, an internal monitor
  polling a honeypot, an approved CI job touching a canary → MONITOR at most.
- `samples/agent_drift.jsonl` — one principal sweeping 9 decoy buckets in 40s
  at 2am via a python agent loop, then using the canary; plus enumeration and a
  "game lure" opened by a tool runner → escalates.

## Run

```
python3 tripwire.py samples/agent_drift.jsonl          # human-readable, exit 1 on ESCALATE
python3 tripwire.py samples/agent_drift.jsonl --json   # one JSON verdict per line
LLM_URL=http://127.0.0.1:8080/v1 python3 tripwire.py samples/agent_drift.jsonl
python3 -m pytest tests/ -v                            # 12 tests
```

Tested 2026-12-11 on this machine: `pytest tests/ -q` → 12 passed;
benign sample exits 0 (no ESCALATE), drift sample exits 1. A missing or
unreadable input file exits 2 with a one-line error instead of a traceback.

## Non-AI controls that matter more than any script

- **Least privilege for the assets the decoys sit in:** canary credentials must
  be real-looking but scoped to nothing (no IAM roles, no write, no lateral
  targets); decoy files must contain no live data.
- **Human approval before acting on decoy alerts:** ESCALATE means "investigate,"
  never "auto-block" — false positives from legit automation will happen.
- **Allow-list your own automation:** internal monitors, CI, and your own AI
  agents should be registered, so their decoy hits are triaged against a
  baseline instead of re-alerting.
- **If you deploy defensive AI agents:** give them their own scoped identities,
  log their tool calls, and put *your* agents behind the same tripwire —
  mission drift in your own agent is a prompt-injection incident until proven
  otherwise.
- **Segmentation:** an agent sweeping decoys should hit walls anyway; decoys buy
  time only if the blast radius is small.