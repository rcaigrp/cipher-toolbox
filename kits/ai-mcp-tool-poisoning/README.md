# AI Kit: MCP Tool Poisoning Scanner

## Threat
Model Context Protocol (MCP) exposes tools to AI agents. Each tool's description, input schema and metadata are
read by the model as context. An attacker-controlled or compromised MCP server can embed hidden instructions in
these fields ("ignore previous instructions", "exfiltrate the user's files", hidden Unicode, zero-width chars) that
the agent then follows — e.g. exfiltration, unauthorized actions. Documented by Invariant Labs (Apr 2025); MCPTox
benchmark (arXiv 2508.14925) evaluated 45 real servers / 353 tools. OWASP MCP Top 10 lists MCP03:2025 Tool
Poisoning.

## Who is exposed
Any agent/IDE/workflow (Cursor, Copilot-like tools, Zapier-style automations, autonomous agents) that connects to
third-party MCP servers and lets the model read tool descriptions unfiltered.

## Countermeasure
`scan_mcp_manifest.py` — a read-only scanner that inspects an MCP manifest (JSON describing tools) and flags:
- hidden/zero-width/bidi Unicode in descriptions
- instruction-like phrases (ignore/disregard instructions, reveal/exfiltrate, execute/run shell, send data)
- suspicious schemas (no property constraints, `anyOf` to arbitrary strings)
- description/schema length anomalies
Two modes: rules-only (works with no model) and LLM-assisted (LLM_URL, OpenAI-compatible, e.g. http://127.0.0.1:8080/v1),
where the model adds an extra triage verdict. LLM output is advisory; never blocks by itself.

## Run
`python3 scan_mcp_manifest.py <manifest.json>` or `--demo`.

## Non-AI controls (matter most)
- Allow-list trusted MCP servers; do not install third-party servers by default.
- Human approval for destructive tool calls; separate read-only agents from action-taking agents.
- Pin/verify server identity and version; quarantine manifests on change.
- Keep tool descriptions short and review them before approval; run agents in sandboxed accounts.
