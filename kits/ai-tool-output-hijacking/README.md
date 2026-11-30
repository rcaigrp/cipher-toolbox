# ai-tool-output-hijacking — defense kit

Threat: malicious data returned by a tool/MCP server (or poisoned tool
description) is injected into an AI agent's context, hijacking what the agent
does next — unauthorized file reads/writes, credential/data exfiltration,
workflow takeover. Seeded by 2026 research: Agentjacking (MCP injection via
sampling), CrowdStrike agentic tool-chain attacks, OWASP Gen AI agentic
risk.

Countermeasure: `scanner.py` classifies text that would enter an agent's
context (tool outputs, tool descriptions, retrieved docs) for hijack
patterns. Rules-first triage; optional LLM triage via OpenAI-compatible
endpoint (LLM_URL, default http://127.0.0.1:8080/v1).

Non-AI controls: least privilege (read-only, narrowly scoped tools), human
approval for any side-effecting tool call, allow-lists of tools/servers,
short-lived credentials, quarantine + human review of flagged outputs.

Run: `python3 scanner.py samples/*.txt` — exits 1 if any flagged.
