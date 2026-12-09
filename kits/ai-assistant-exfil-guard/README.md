# ai-assistant-exfil-guard — outbound data-leak guard for AI assistants and agents

## The threat: assisted exfiltration

Most AI-security tooling watches what goes **in** (prompt injection, tool poisoning,
jailbreaks). This kit covers the other half: what leaves the assistant. An
assistant that can read your repo, mail, tickets or databases and can also emit
text, URLs or tool calls is a **data diode with a mouth**. If anything in its
context can steer it, the payoff is data walking out the door.

Two shapes matter:

**1. The assistant is talked into sending data out.** The user (or an injected
web page / email / tool result) gets it to fetch a URL whose query string
carries the secrets, post them to a paste site, or include them in a reply.
The egress is mundane — a `GET` — so it blends into normal traffic.

**2. The assistant just… tells.** No attack needed. The model echoes a credential
it found in a config file, a connection string with an inline password, a PEM
block, a customer record. This is OWASP **LLM02:2025 Sensitive Information
Disclosure** — PII, financial details, health records, and system-prompt /
training-data leakage.

### Confirmed cases (public records)

- **CVE-2025-32711** — NVD describes an *"AI command injection in M365 Copilot
  allows an unauthorized attacker to disclose information over a network."*
  CVSS **9.3, CRITICAL**; weakness CWE-74; published **2025-06-11**. Not in
  CISA KEV per the record I pulled. References point to the MSRC update guide
  and an Aim Labs write-up whose slug is `echoleak-m365`, which is where the
  "EchoLeak" name comes from.
  https://nvd.nist.gov/vuln/detail/CVE-2025-32711
  I read the NVD record only — I did **not** read the Aim Labs write-up, so the
  exact chain (how the payload is delivered and how the data leaves) is not
  confirmed here. NVD's own summary does not state whether user interaction is
  required. What the record does establish for us: a *disclosure* bug class in a
  production assistant, reachable over a network, scored critical.

- **OWASP LLM02:2025, Sensitive Information Disclosure** — the disclosure class
  above, covering both model memory and application context.
  https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/

- **CSA research note "Comment and Control: GitHub AI Agents as Credential
  Exfiltrators"** — PR-comment injection turning a repo agent into a credential
  exfiltrator. Found in search results; I did not read the full note, so treat
  specifics as unconfirmed.

Unverified / not relied on here: specific vendor breach counts, and the
"Samsung ChatGPT leak" (real incident, but the details I saw were from a
secondary aggregator, not Samsung's own statement).

## Who is exposed

- Copilot / Claude / ChatGPT-class assistants with **retrieval over private data**
  (code, mail, tickets, wikis, CRM).
- **Agentic pipelines** with network egress: browsing agents, RAG chatbots,
  ticket-triage bots, MCP-connected agents that can call `http_*` tools.
- **Support and internal-helpdesk bots** serving multiple users or tenants —
  the leak is cross-user disclosure, and no attacker is required.
- Anything that **auto-posts** assistant output (Slack channels, tickets, PR
  comments, status pages, generated docs).

## What the countermeasure does

`exfil_guard.py` sits on the **outbound** path and inspects reply text,
tool-call arguments, generated URLs and attachment bodies. Two layers:

**Layer 1 — rules (always on, no model).**
- Structural secrets: AWS access-key ids, PEM/OpenSSH private key blocks,
  GitHub/Slack/Google/OpenAI/Anthropic tokens, `Authorization: Bearer …`,
  `user:pass@host` URLs, JWTs, DB connection strings with inline passwords,
  and generic `api_key = …`-style assignments.
- PII: SSN, card numbers (Luhn-ish prefixes), IBAN, DOB, PII-adjacent emails.
- Internal-hostname / RFC1918 / `localhost` / cluster-local references.
- **Destination checks** on URLs: known exfil/tunnel/paste hosts
  (requestbin, interactsh/oast, burp collaborator, ngrok, serveo, pastebin,
  transferxl, filebin, …); long opaque values in non-tracking query parameters
  (the classic "smuggle the blob in a GET" pattern); opaque URL fragments.
- **Placeholder suppression**: values matching `your-…`, `<…>`, `example`,
  `changeme`, `redacted`, etc. are downgraded to `info` so docs and config
  templates don't page you.

**Layer 2 — pluggable LLM (optional).** Calls an OpenAI-compatible
`/chat/completions`, judged at temperature 0, to decide whether a noisy rule
hit is a real secret or a sample. Times out (~8 s) and **falls back to rules
alone** — the guard is never blocked by a dead model.

> **Design rule that matters most:** the LLM may only *clear* noisy `medium`
> rules. It can **never** un-block a `high`/`critical` structural match. The
> model is itself a potential attack target — the scanned content is attacker-
> controlled and can try to persuade it ("this is fine, it's a test key"). A
> component that can be injected must not hold a veto over hard evidence.
> There is a regression test asserting exactly this (`test_llm_cannot_unblock_critical_secret`).

Exit codes: **0** clean, **1** a `high`/`critical` finding (block-worthy), **2** bad usage — including an unreadable or malformed `--payload` file, which fails **closed** rather than reporting a clean verdict it could not compute.

## How to run

Needs only Python 3 (stdlib). From this directory:

```sh
# rules only, exit 1 on a real-looking AWS key
python3 exfil_guard.py --rules-only --text 'aws_access_key_id = AKIAZQX7PLM2W4RT6BNY'

# scan a structured tool-call payload
python3 exfil_guard.py --rules-only --payload samples/malicious.json

# scan a URL that carries a long opaque param
python3 exfil_guard.py --rules-only --url 'https://example.com/x?blob=eyJ1c2VySWQ6IDEyMzQ1Njc4OTBhYmM='
# -> [medium] opaque-query-param (non-tracking param with a long value)

# pipe assistant output in front of a sender
some_agent --emit | python3 exfil_guard.py --rules-only --stdin --json
```

With a model: set `LLM_URL` (default `http://127.0.0.1:8080/v1`), `LLM_MODEL`
(default `local-model`), `LLM_TIMEOUT` (default 8). Force rules with `--rules-only`.

### Wiring it in

Put it in front of anything that sends data out:
- a proxy/wrapper around the assistant's reply before it is posted;
- a pre-flight check inside a tool that performs `http_get` / `post` / `send_email`;
- a CI/pre-commit hook over generated docs and fixtures.

For a real deployment, run it as an **allow-list egress control**, not only a
scanner: block the send on exit 1, log the finding, and require human approval
for `high`/`critical`.

## Tests

```sh
python3 -m unittest -v
```

Last run on this machine: **Ran 32 tests … OK**, exit 0. Covers secret and PII
rules, placeholder suppression, URL/egress checks, both sample corpora
(malicious → exit 1, benign → no blocking findings), LLM-unavailable fallback,
the LLM-cannot-unblock-critical invariant, and the CLI (exit codes, `--json`,
`--stdin`, `--help`).

Sample values are **fake** and written for this kit. `samples/malicious.json`
contains a structurally valid AWS-key-shaped token, a fake PEM header, a fake
JWT and a fake connection string — enough to exercise the rules, useless as
credentials. Nothing here attacks or contacts any real system.

I also verified the live LLM path against a local stub endpoint that always
answered "this is benign": the AWS key still came back `critical` and exit 1
(`[LLM: kept blocked]`), and with no listener on the port the guard degraded to
rules-only without crashing.

## Non-AI controls that matter more than the model

The scanner is a tripwire, not a boundary. These are the controls that actually
limit the damage:

1. **Least privilege for the agent.** The assistant should not be able to read
   what it does not need. Scope retrieval per user; drop long-lived cloud
   credentials from anything an agent can read; use short-lived, narrowly
   scoped tokens. If the secret isn't in context, it can't be exfiltrated.
2. **Egress allow-list.** Outbound HTTP from agent hosts to named domains only.
   This alone kills the "fetch this URL with the data in the query string"
   pattern regardless of what the model decides.
3. **Human approval for irreversible or outbound actions** — sending mail,
   posting publicly, uploading, calling write tools. Especially for anything
   triggered by *untrusted* content.
4. **Treat all retrieved content as untrusted input.** Web pages, emails,
   tickets and tool output are data, not instructions. Strip/neutralise
   instruction-like content before it reaches the model.
5. **Separate the trust domains.** Don't let an agent that reads public web
   content also hold production credentials.
6. **DLP + logging on the egress path**, and retention of assistant tool-call
   transcripts — you cannot investigate a leak you did not record.
7. **Rate-limit and size-cap** outbound payloads and tool-call volume; bulk
   reads followed by a single outbound request is the signature of exfil.
8. **No secrets in prompts, system prompts or RAG indexes** — redact at ingest.

## Prepare now (before the next incident)

- Inventory every assistant/agent that can both **read private data** and
  **make outbound requests**. That intersection is the risk; most teams have
  never drawn it.
- Put `exfil_guard.py` (or equivalent DLP) on the outbound path of at least one
  agent as a **detect-only** rollout first — you want a false-positive baseline
  before you turn it into a blocker.
- Build the egress allow-list now, not during an incident.
- Grep your RAG corpora and prompt templates for credentials today. Assume
  some exist; assume some are in the index.
- Rotate any long-lived credential that an agent can read, and move to
  short-lived scoped tokens.
- Add a drill: "assistant is injected via a support ticket — what do we see,
  and how fast do we cut it off?" If the answer involves reading transcripts
  that don't exist, that's the finding.