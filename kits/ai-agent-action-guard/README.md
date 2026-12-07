# AI Threat Lab — Agent Action Guard (pre-execution approval gate)

Threat: AI agents executing tool calls (filesystem, shell, email, network) without a human gate.
One prompt injection, misread goal or poisoned tool output can turn a helpful agent into a
destructive or exfiltrating one. MITRE ATLAS / OWASP LLM Top 10 (LLM06, LLM08 excessive agency).

Countermeasure: `agent_action_guard.py` — inspect a proposed agent tool action before execution.
Deterministic regex rules flag shell exec, file delete/overwrite, external send, credential access,
external network. An optional loopback OpenAI-compatible model (LLM_URL, rules-first) adds a verdict.
Fails closed: no model or any doubt -> REVIEW (exit 1), requiring human approval.

Run: python3 agent_action_guard.py "<proposed action text>"
Exit 0 = CLEAR (auto-eligible), exit 1 = REVIEW (human gate). Sample cases in samples/cases.json;
tests: python3 test_agent_action_guard.py (OK).

Non-AI controls that matter: least-privilege agent accounts, allow-lists of tools/paths,
human-in-the-loop for any destructive/external/credential action, isolated sandboxes,
full logging of every action and the approver, dry-run mode for shell/file operations.

Defensive only; never executes the action itself; loopback model calls carry no tools or credentials.
