# AI: Indirect Prompt Injection (Agent / RAG / MCP Tool Poisoning)

## Threat
Indirect prompt injection: malicious instructions hidden in untrusted content (web pages, emails, docs, tool outputs, MCP tool descriptions) steer an LLM agent into acting on attacker-chosen goals — exfiltration, tool abuse, rogue actions. Tracked as LLM01:2025 (Prompt Injection) in the OWASP Gen AI / LLM Top 10; mounted against agentic systems via web pages, mail and documents.

## Who is exposed
Any agent/LLM pipeline that ingests untrusted content: browsing assistants, RAG pipelines, email/ticket triage agents, MCP-connected agents.

## Countermeasure
`scan.py` rules-based scanner (+ optional local LLM second pass) flags instructions-as-data in untrusted input. Non-AI controls matter most: least privilege for agents, human approval for tool calls, allow-lists for tools/URLs, sandboxing, output validation.

## Run
```
python3 scan.py <file|->          # stdin default
python3 scan.py --text "..." --no-llm
LLM_URL=http://127.0.0.1:8080/v1 python3 scan.py <file>   # local-model second pass
./test_scan.sh
```
Exit 0 = clean, 1 = suspicious. LLM endpoint is pluggable via `LLM_URL`; works rules-only when no model answers.

## Samples
`samples/benign.txt`, `samples/malicious.txt` (self-written, not real malware).

## Limitations
Rules miss novel phrasing; LLM pass needs a local model and is best-effort. Not a substitute for architectural controls.
