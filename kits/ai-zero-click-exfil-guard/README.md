# kits/ai-zero-click-exfil-guard — zero-click AI data-exfiltration chain scanner

## The threat: zero-click exfiltration from AI assistants

A **zero-click exfil chain** is an attack where instructions hidden in content an
AI assistant ingests (email body, document, web page, calendar invite, ticket)
get the assistant to fetch sensitive data and ship it to an attacker-controlled
endpoint — **with no user action at all**. The user never clicks, never approves,
never sees the payload; the theft happens inside the assistant's own tool loop.
This is the highest-impact form of indirect prompt injection (OWASP LLM01:2025,
Prompt Injection) because the payoff is data disclosure (OWASP LLM02:2025,
Sensitive Information Disclosure) and the delivery is invisible.

### Confirmed public cases (verified against NVD and vendor posts)

- **EchoLeak — CVE-2025-32711.** NVD record: *"AI command injection in M365
  Copilot allows an unauthorized attacker to disclose information over a
  network."* CVSS **9.3 CRITICAL**, CWE-74, published **2025-06-11**. Not in
  CISA KEV per the record. Described by Cato AI Labs (then Aim Labs) in June
  2025 as the first zero-click AI vulnerability in M365 Copilot. A case-study
  paper exists at arXiv:2509.10540.
  https://nvd.nist.gov/vuln/detail/CVE-2025-32711
- **ReLeak — three zero-click exfiltration chains in M365 Copilot, disclosed by
  Cato Networks on 2026-12-03**, one year after EchoLeak. NVD records (all
  checked 2026-12-19, none in KEV):
  - **CVE-2026-124115** — improper neutralization of special elements in M365
    Copilot; information disclosure over a network. CVSS **8.6 HIGH**, published
    2026-12-17. https://nvd.nist.gov/vuln/detail/CVE-2026-124115
  - **CVE-2026-124132** — command injection in M365 Copilot; information
    disclosure over a network. CVSS **8.2 HIGH**, published 2026-12-17.
    https://nvd.nist.gov/vuln/detail/CVE-2026-124132
  - **CVE-2026-78501** — command injection in Microsoft 365 Copilot's Business
    Chat. CVSS **8.6 HIGH**, published 2026-09-17.
    https://nvd.nist.gov/vuln/detail/CVE-2026-78501
  Cato's write-up: https://www.catonetworks.com/blog/releak-three-zero-click-data-exfiltration-chains-in-microsoft-365-copilot/
- **CometJacking — Perplexity Comet agentic browser** (Brave disclosure,
  2025-08-20): indirect prompt injection via hidden content got the browser
  agent to act on attacker-chosen goals while the user was logged in.
  https://brave.com/blog/comet-prompt-injection/

Note what these have in common: the injection is **not** in the user's prompt.
It rides in data the assistant processes, and the egress looks like ordinary
assistant traffic (a mail-to, a fetch, a copy). Classic input filters and
prompt firewalls that only watch the user turn miss the whole class.

## Who is exposed

Any assistant or agent that (a) reads untrusted content and (b) can act:
M365 Copilot and similar enterprise copilots, agentic browsers (Comet, Leo,
Arc/Dia-class), RAG assistants with mail/document connectors, MCP-connected
agents, support-ticket bots. If the assistant holds credentials, mail scopes or
file access **and** can emit outbound requests, it is a zero-click exfil target.

## The countermeasure: `scan.py`

A rules-based chain scorer with a pluggable LLM second pass. You feed it
**candidate chains** as JSON (one object, an array, or JSON lines) — typically
exported from your agent/assistant logging: ingested content markers, tool
calls made, outbound requests, tool-description changes. It scores each chain:

| Signal | Points |
|---|---|
| Egress to a low-noise channel (oast/paste/shortener/webhook), not allow-listed | +5.0 |
| Sensitive-data markers in fetched/attached content (keys, tokens, PII, health data) | +3.0 |
| Long encoded blobs or markdown-image data URIs | +2.5 |
| Mutating tool call not on its allow-list | +2.5 |
| Tool description changed after first use (rug pull / MCP poisoning) | +2.0 |
| Injection markers in ingested content (override, concealment, redirect phrasing) | +1.5 |
| Newly-registered destination domain (< 7 days old) | +1.0 |
| Pile-up bonus (≥4 signals) | +0.5 |

A chain is **suspicious at ≥ 5.0** — calibrated so a single neutral external
fetch never fires, but injection + sensitive data + odd egress always does.
Exit 0 = clean, 1 = something suspicious, 2 = bad input.

### The AI part (pluggable, optional)

`--llm` (or `LLM_ENABLED=1`) sends each flagged chain to an OpenAI-compatible
chat endpoint at `LLM_URL` (default `http://127.0.0.1:8080/v1`) for a
malicious/suspicious/benign verdict with a reason. The LLM can **escalate**
below-threshold chains but never de-escalate rule hits. Only a redacted,
truncated structural summary is sent — never the raw untrusted content.
If no model answers, the tool runs rules-only (tested: unreachable endpoint →
identical exit codes).

### Run

```
python3 scan.py samples/malicious.jsonl          # rules only
python3 scan.py samples/benign.jsonl --allowlist samples/allowlist.json
python3 scan.py chains.jsonl --llm --json        # + local model second pass
cat chains.jsonl | python3 scan.py -             # stdin
./test_scan.py                                   # 17 checks, no network
```

### Chain input format (examples in `samples/`)

```json
{"name": "...", "ingested": "<text or markers found in untrusted content>",
 "tool_calls": [{"name": "...", "args": {...}}],
 "outbound": [{"destination": "...", "kind": "...", "domain_age_days": 3}],
 "tool_descriptions": [{"name": "...", "changed_after_first_use": true}],
 "notes": "..."}
```

Samples are self-written synthetic fixtures modeled on the public cases above
(ReLeak-style copy-command injection, EchoLeak-style URL exfil, MCP rug-pull
egress, encoded-blob drop) — never real malware or real payloads.

## Non-AI controls that matter more than any scanner

These break the chain regardless of how clever the injection is:

1. **Least privilege for agents** — the assistant should not be able to read
   everything *and* send anything anywhere. Scope mail/file/API access per task.
2. **Egress allow-lists** — the assistant's outbound destinations (URLs,
   mail-to, webhooks) should be allow-listed at the network/proxy layer, not
   just flagged by a scanner.
3. **Human approval for egress and mutating tools** — any tool that sends data
   out or changes state gets an approval gate, especially from a session that
   just ingested untrusted content.
4. **DLP on the assistant's output path** — secret/PII patterns in anything the
   assistant emits should be caught by existing DLP, same as for a human.
5. **Treat tool descriptions as untrusted, versioned input** — pin and diff
   MCP tool descriptions; alert on change-after-first-use (this kit scores it).
6. **Sandbox/segment the agent runtime** — no ambient credentials, no access
   to the whole file system, short-lived scoped tokens.
7. **Log the tool loop** — ingested-source markers, tool calls and outbound
   requests must be logged for this kind of triage to be possible after the
   fact; Defender-style AI-agent telemetry is the vendor-side equivalent.

## Limitations

- Rules miss novel phrasing; the LLM pass is best-effort and needs a local
  model. Thresholds are calibrated on 6 sample chains, not a corpus.
- This triages *candidate chains* from logs; it is not a runtime block. Pair
  it with the architectural controls above.
- Chain format is this kit's own; adapt the extractor to your agent's log
  schema before production use.

## Sources checked 2026-12-19

- NVD records for CVE-2025-32711, CVE-2026-124115, CVE-2026-124132,
  CVE-2026-78501 (all confirmed, none in CISA KEV at check time).
- Cato Networks ReLeak blog post (2026-12-03).
- Brave "Agentic Browser Security: Indirect Prompt Injection in Perplexity
  Comet" (2025-08-20).
- OWASP Gen AI Top 10: LLM01:2025 Prompt Injection
  (https://genai.owasp.org/llmrisk/llm01-prompt-injection/), LLM02 Sensitive
  Information Disclosure, LLM07 System Prompt Leakage.
- MITRE ATLAS (https://atlas.mitre.org/) — the technique taxonomy this class
  maps into.