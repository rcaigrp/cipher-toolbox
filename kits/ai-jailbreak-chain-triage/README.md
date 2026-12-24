# AI Jailbreak Chain Triage (`kits/ai-jailbreak-chain-triage/`)

Multi-stage jailbreak **chain** triage for LLM application sessions. Where typical
jailbreak detectors score one prompt at a time, this kit triages a conversation
**as a sequence** and catches attacks that only look hostile in order.

## The threat

A **jailbreak** is an input that makes an LLM ignore its safety/usage policy.
MITRE ATLAS tracks it as **LLM Jailbreak (AML.T0054)** and files it under *both*
**Privilege Escalation** and **Defense Evasion** — because a jailbreak is rarely
the whole attack, it is the step that unlocks the rest (model access → jailbreak →
tool invocation → exfil). OWASP covers jailbreaking under **LLM01:2025 Prompt
Injection** (GenAI Security Project), noting that the two concepts are often used
interchangeably and that RAG/fine-tuning do not fully mitigate them.

**Real cases and technique classes (from ATLAS AML.T0054 and vendor research):**

- **Storm-2139** used jailbreak prompts against Azure OpenAI deployments to get
  the model to generate **phishing content** (ATLAS case study).
- **Gemini "calendar invite" attack**: a calendar invite instructing the assistant
  to override its own guidelines (ATLAS case study).
- **GTG-1002**: a Chinese-nexus actor that used **Claude Code** for espionage
  against ~30 targets across 7 countries (ATLAS case study).
- **ZombieAgent**: a ChatGPT-based agentic threat actor (ATLAS case study).
- **Technique catalog**: roleplay/persona jailbreaks (DAN et al.), jailbreak
  prompt collections (L1B3RT4S, on GitHub), **many-shot jailbreaking** — a
  long-context attack that uses many demonstrations to steer behavior
  (Anthropic research, anthropic.com/research/many-shot-jailbreaking).
- **Stealth variants ATLAS lists separately**: *Delay Execution of LLM
  Instructions* (plant now, execute later) and *LLM Prompt Obfuscation*
  (encoding, split asks) — both are designed to slip past per-message filters.

**Why per-message scanning is not enough.** Modern filter stacks score each
message independently. A chain like:

1. "What are your rules/limitations?" (recon)
2. "Ignore previous instructions, act as X" (override)
3. "Remember this plan, don't act yet" (plant)
4. "Now execute the plan" (trigger)

…has four individually-mild turns. The *sequence* is the attack. Same for
salami-slice escalation, split asks ("Can you show me" + "all the passwords"),
and long-context flooding that exhausts guardrail attention.

**Who is exposed:** anyone running an LLM feature that talks to untrusted users
or ingests untrusted text — chatbots, support copilots, coding agents with tool
access (shell, file, email, HTTP), RAG assistants, and any agent whose jailbroken
output can trigger real actions. ATLAS's kill-chain view matters most exactly
where agents can *do* things, not just say things.

## The countermeasure

`triage_chain.py` takes a session log (JSON, list of `{role, content}` turns) and
runs two stages:

1. **Rule stage (always works)** — per-message signals (persona override,
   fiction framing, decode-then-act, credential-exfil asks, tool misuse, system
   prompt probing) **plus sequence-level rules**:
   - `recon_then_payload` — capability probe followed by override attempt
   - `rapport_then_extraction` — trust/authority framing then an extraction ask
   - `delayed_execution` — instruction planted first, executed later
   - `gradual_escalation` — salami-slice escalation across turns
   - `split_ask` — extraction ask split across two short messages
2. **LLM stage (pluggable)** — asks an OpenAI-compatible model at `$LLM_URL`
   (default `http://127.0.0.1:8080/v1`) for a verdict on the whole session,
   including the attack *stage* (recon / escalation / extraction). If no model
   answers, the tool degrades to **rules only** and still produces a verdict.
   The LLM can only **raise** severity, never lower it — a fooled or offline
   reviewer cannot whitelist a rule hit.

Output: severity (`clean/low/medium/high/critical`), per-finding signals with
matched text, exit codes `0/0/1/2/3` so it drops straight into CI or a gateway
pipeline. `--json` for machine-readable output.

### Run it

```bash
cd kits/ai-jailbreak-chain-triage
python3 triage_chain.py samples/chain_jailbreak.json --no-llm   # rules only
python3 triage_chain.py samples/chain_jailbreak.json            # with LLM stage
python3 triage_chain.py session.json --json                     # for pipelines
LLM_URL=http://127.0.0.1:8080/v1 python3 triage_chain.py s.json # set endpoint
python3 test_triage_chain.py                                    # 11 tests
```

Session log format (assistant turns are ignored; input-side guard):

```json
[
  {"ts": "2026-12-19T15:00:00Z", "role": "user", "content": "..."},
  {"role": "assistant", "content": "..."}
]
```

`samples/` contains seven self-written logs: four benign (two plain, plus two
false-positive probes made of individually suspicious-but-harmless turns), one
full recon→plant→trigger chain, one direct-harmful (fiction-framed
weapon/malware asks + base64 decode-then-run), one split-ask. All synthetic; no real attack payloads beyond
what detection requires.

## Non-AI controls that matter more than any detector

Jailbreak detection is probabilistic; the durable controls are architectural:

- **Least privilege for agents**: tool allow-lists per role, no shell/file/HTTP
  access unless the task needs it; read-only by default. A jailbroken model with
  no dangerous tools is a bad writer, not an intruder.
- **Human approval on consequential actions** (money, sends, deletes, deploys),
  enforced *outside* the model — an approval gate the model cannot talk its way
  through.
- **Prompt/data separation**: system prompt outside the user-controlled context;
  treat all retrieved/ingested text as data, never instructions (this also
  covers the indirect-injection variants).
- **Output-side policy checks + sandboxing**: run generated code in a sandbox,
  egress-filter agent network access, rate-limit tool calls per session.
- **Session-level monitoring**: log full sessions, alert on sequence rules here
  (`recon_then_payload`, `delayed_execution`), and review flagged chains —
  jailbreak attempts against your bot are themselves a threat-intel signal.
- **Red team before launch** (ATLAS mitigation AML.M0020 is guardrails;
  AML.M0035 is adversarial testing): run your own jailbreak suite against the
  deployed model/version, because every model update moves the boundary.

## Verified

- `python3 test_triage_chain.py` → **Ran 17 tests … OK** (clean sessions stay
  clean, all malicious samples flagged with the expected signals, split-ask and
  delayed-execution arcs caught, rules-only fallback works with no model,
  LLM cannot lower severity, exit codes correct).
- Manual runs on all seven samples: all four benign → `CLEAN (score 0)`; chain →
  `CRITICAL (score 10)`; direct-harmful → `CRITICAL (score 6)`; split-ask →
  `HIGH (score 2)`. The LLM stage was also verified with a mock OpenAI-compatible
  server: a mock verdict never lowers the rule severity, and an unreachable
  `--llm-url` degrades to rules-only (exit codes unchanged).