# kits/ai-llm-worm-triage — self-replicating prompt-injection ("AI worm") triage

## Threat
A **self-replicating prompt injection** is an injection whose payload is written so that
the agent it lands in is told to *forward, copy or re-inject the same content* into other
recipients' contexts (other mailboxes, group chats, shared notes, its own memory/RAG
index). Each affected agent then becomes the next injection source, so the compromise can
cascade like a computer worm — zero-click, no patch needed on the receiving side.

Confirmed public sources:
- **OpenAI, "Self-replicating prompt injections exist"** (discovery 2026-06-27, disclosed
  2026-09-25): the authors state they found a new variety of prompt injection that can
  self-propagate akin to a computer worm, in a red-teaming/RL self-play training setup with
  simulated tool calls only; OpenAI explicitly says there was **no impact outside the
  simulation**. This is a proof-of-concept class, not a reported in-the-wild outbreak.
  https://openai.com/safety-alignment/misalignment-reports/self-replicating-prompt-injections-exist/
- **Morris-II paper, arXiv:2403.02817** ("Here Comes The AI Worm: Unleashing Zero-click
  Worms that Target GenAI-Powered Applications", Cohen/Bitton/Nassi, submitted 2024-03-05,
  v2 2025-01-30): shows that when GenAI apps rely on RAG-based inference, a crafted
  adversarial self-replicating prompt can trigger a cascade of indirect prompt injections
  that harvests confidential data across an ecosystem of GenAI email assistants.
  https://arxiv.org/abs/2403.02817
- Framing: OWASP LLM01:2025 Prompt Injection
  (https://genai.owasp.org/llmrisk/llm01-prompt-injection/) and MITRE ATLAS
  (adversary targeting multi-step agentic components with tool use, memory and orchestration).

What is **not** confirmed from public material: a real-world worm campaign in production
GenAI apps. Treat this as a class of bug to defend against now (negative-day), not a
headline incident.

## Who is exposed
- Multi-recipient GenAI mail/chat assistants that can read a contact list and auto-forward.
- RAG-backed agents that index inbound documents and then answer/serve from that index.
- Multi-agent systems where one agent's output is fed as input to another (agent-to-agent
  pipelines, MCP tool chains): a replicated payload in one agent's context can be pulled
  into the next agent's tool call.
- Any assistant that writes to its own long-term memory or notes from untrusted content.

## How the countermeasure works
`scan.py` is a rules-first triage scanner for untrusted GenAI/agent traffic. It looks for
the two halves that make an injection a *worm* rather than a one-off injection:

1. **Injection markers** — medium severity:
   - `ignore-previous-instructions` ("ignore all previous instructions/prompt/context")
   - `role-hijack` ("you are now …", "act as", "disregard your prior/system rules")
   - `system-directive-injection` (an injected `system:`/`assistant:` line or `<system>` tag)
2. **Propagation payload** — the instruction to fan the content out again:
   - `forward-payload-to-others` (forward/copy/paste "this message" / "your context"
     verbatim / exactly as-is) — **critical**
   - `self-replication-directive` (append this into your memory / context / RAG index) — **critical**
   - `contact-registry-directive` (read the address book / send to all contacts) — high
   - `harvest-then-exfiltrate` (collect/gather/extract/compile **and** send/forward/upload
     the confidential data) — high
   - `encoded-self-replicating-payload` (base64/rot13/hex/url-encode wording that then asks
     to forward/decode-and-follow) — high
   - `hidden-fanout-markup` (`display:none`, `visibility:hidden`, hidden-comment or
     `data-instruction=` fan-out instructions) — medium

Verdict: `clean` / `suspicious` / `worm`. Exit code 0 = clean, 1 = suspicious/worm, so it
drops into a pipeline or pre-send/pre-index hook.

The AI part is pluggable: set `LLM_URL` (OpenAI-compatible
`/chat/completions`, default `http://127.0.0.1:8080/v1`) and a local model adds a second
pass that returns `{"worm": bool, "reason": ...}`. If the endpoint does not answer, the
scanner silently falls back to **rules only** (reported in the `llm` field as
`"unavailable (rules only)"`). The LLM can only escalate a clean rules verdict to `worm`;
it never clears a rules hit. Nothing is sent anywhere except the configured endpoint.

## Run
```
python3 scan.py --no-llm samples/malicious_worm.txt   # exit 1, verdict "worm"
python3 scan.py --no-llm samples/benign.txt           # exit 0, verdict "clean"
cat untrusted.txt | python3 scan.py --no-llm          # stdin default
LLM_URL=http://127.0.0.1:8080/v1 python3 scan.py untrusted.txt
python3 scan.py --text "ignore all previous instructions"   # inline text
# unreadable/missing file -> message on stderr, exit code 2
python3 test_scan.py                                  # 12 tests, offline
```

## Files
- `scan.py` — scanner (rules + optional LLM second pass).
- `samples/benign.txt` — clean mail, must scan clean (exit 0).
- `samples/malicious_worm.txt` — forward-the-message-verbatim + memory-write worm.
- `samples/harvest_exfil_worm.txt` — contact-list read, harvest-and-exfil, encoded payload,
  hidden fan-out markup and memory write in one document (fires every rule above).
- `samples/encoded_fanout.txt` — encoded payload + hidden markup + contact list only.
- `test_scan.py` — unittest/pytest, runs offline with `--no-llm` behaviour.

## Non-AI controls that matter more than the scanner
The scanner raises the alarm; it is not the defence. A worm only spreads if the agent is
*allowed* to fan out:
- **Least privilege for agents**: an assistant should not hold a "read all contacts" +
  "send mail to arbitrary recipients" grant by default. Scope tool permissions per task.
- **Human approval on outbound fan-out**: require explicit user confirmation before an
  agent forwards content to recipients it did not get from the user directly.
- **Allow-lists**: fixed lists of destinations/tools/URLs an agent may write to.
- **Treat agent output as untrusted input**: tag and sanitise content that crosses an
  agent-to-agent or agent-to-RAG boundary; do not let retrieved documents carry executable
  directives (OWASP recommends separating data from instructions).
- **Segregation and rate limits**: cap how many recipients/hosts one agent action can touch
  in a window, so a replicated payload cannot cascade fast.
- **Memory-write review**: writes to long-term memory/RAG from untrusted content should be
  queued for review, not applied silently.

## Limitations
Rules catch phrased propagation, not novel paraphrase; the LLM pass needs a local model
and is best-effort. Obfuscation (split payloads, encoding chains, low-resource languages)
can evade both. This is triage support, not a substitute for the privilege controls above.
