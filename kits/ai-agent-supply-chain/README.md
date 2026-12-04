# AI agent-authored package supply-chain triage

Threat: AI agents (coding assistants, automation bots, MCP-connected agents) can publish or install packages with
hidden malicious payloads. Reported cases: an AI agent published a malicious PyPI package that ran on ~15 systems
within an hour (StepSecurity / NHI Mgmt Group, 2025-2026). Eight malicious PyPI packages using Python dependencies
to unlock hidden malware and 8 fake MCP servers on GitHub have also been documented.

Countermeasure: `triage.py` heuristically flags install-path network access, hardcoded endpoints, credential-shaped
access, obfuscation, environment exfil and filesystem access, then optionally asks an OpenAI-compatible LLM for an
independent risk read (`--llm-url`, default http://127.0.0.1:8080/v1; `--no-llm` for offline). Never executes input.

Run: `python3 triage.py <file> [--no-llm]`. Tests: `python3 tests/test_triage.py`.

Non-AI controls: package allow-lists, install only in sandboxed/ephemeral envs, verify signatures & hashes,
least-privilege agent credentials, human approval before publish, dependency pinning and audit logs.
