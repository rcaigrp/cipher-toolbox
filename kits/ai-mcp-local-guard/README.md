# AI Kit: ai-mcp-local-guard — local MCP endpoint hijack guard

## Threat (attack ON AI systems: MCP trust-boundary hijacking)

AI agents increasingly talk to **local MCP servers** (Model Context Protocol) over HTTP on
loopback — e.g. a CI-integration MCP server holding a Personal Access Token (PAT) in its
environment. The dangerous assumption is that "localhost-only" means "only my apps can reach
it". It doesn't:

- **DNS rebinding defeats the loopback boundary.** An attacker page makes a hostname resolve
  first to the attacker's IP, then (TTL 0) to `127.0.0.1`. The victim's browser then sends real
  HTTP requests to the victim's own MCP server, with the attacker-chosen `Host` header — and
  same-origin policy does not stop it, because from the browser's point of view the page and
  the target are now the "same origin".
- If the server does not validate `Host`/`Origin`, the page can call `tools/call` and act with
  the **server-held token**, not the victim's credentials.

### Real, confirmed cases (NVD records, checked 2026-12-10)

- **CVE-2026-95855** (CVSS 9.0, published 2026-12-09): `@circleci/mcp-server-circleci` < 0.17.0
  — local HTTP transport did not validate Host and Origin headers; a malicious webpage used DNS
  rebinding to reach a victim's local MCP endpoint and invoke tools with the server-held CircleCI
  PAT (run pipelines, rerun workflows, initiate rollbacks). Fixed in 0.17.0.
  Advisory: https://github.com/CircleCI-Public/mcp-server-circleci/security/advisories/GHSA-jwj7-74jh-p5c4
- **CVE-2026-95856** (same package, < 0.16.1): `run_evaluation_tests` interpolated
  `promptFiles[].fileName` unquoted into shell commands in a generated pipeline config —
  unauthenticated command injection in the CircleCI runner. Same class as CVE-2026-148952-style
  tool-parameter injection: *the tool argument is attacker input, even when the caller is
  "your own agent".*
- **CVE-2026-129311** (CVSS 10.0): `@enclave-vm/core` sandbox escape for AI agent code execution —
  related reminder that the agent runtime itself is part of the attack surface.

The MCP specification's transport security section (modelcontextprotocol.io, 2025-06-18 and the
2026-07-28 revision) explicitly requires servers to validate the `Origin` header and reject
requests with unexpected `Host` values precisely to stop rebinding. Many servers don't.

### Bug class / where else it lives

Any local dev tool that (a) binds loopback HTTP, (b) trusts request origin implicitly,
and (c) holds long-lived credentials: MCP servers, IDE language servers with HTTP transports,
agent "gateway" sidecars, vector-DB local APIs, Ollama-style model servers with auth off.
Variant analysis: grep your fleet for `--port`/`--http`/`--sse` flags plus token env vars.

## Who is exposed

- Developers/CI engineers running MCP servers (CircleCI-style integrations being the named case).
- Teams whose AI agents are given servers that hold PATs "so the agent doesn't need login".
- Anyone whose browser is the delivery vector — no malware needed, just a visited page.

## Countermeasure

Two read-only tools, both with a pluggable AI layer (OpenAI-compatible endpoint from `LLM_URL`,
default `http://127.0.0.1:8080/v1`; rules-only fallback when no model answers — the model's
verdict is advisory and never changes exit codes):

1. `check_local_mcp.py` — **exposure check** (run on your own machine):
   - scans MCP client configs for the dangerous pattern: server run in service mode
     (`serve`/`--http`/`--sse`/URL) **and** token-shaped env vars → `TOKEN_BESIDE_SERVER` (high);
   - probes **loopback ports only** (127.0.0.1, never any other host) with a single MCP-style
     `initialize` POST under three header variants: correct Host, attacker Host (`evil.example`),
     cross-origin Origin. A service that answers the attacker-Host probe → `HOST_NOT_VALIDATED`
     (high, the CVE-2026-95855 pattern). Never sends tokens, never sends anything but that one
     request per port.
2. `triage_mcp_logs.py` — **log triage**: flags non-loopback `Host` headers (rebinding signature),
   cross-origin `Origin` headers, and sessions hammering `tools/call` after `initialize`.
   Flagged lines are sent to the LLM for a per-line "hijack attempt?" verdict; falls back to
   rules alone.

Exit codes: 0 = clean, 1 = high finding (usable in CI / pre-commit).

## Run

```bash
# exposure check (default scans common config paths + common MCP dev ports)
python3 check_local_mcp.py --no-llm
python3 check_local_mcp.py --config ~/.cursor/mcp.json --ports 3333 --json

# log triage
python3 triage_mcp_logs.py /var/log/mcp-server-access.jsonl --no-llm

# tests (local machine only; no model needed)
python3 tests/test_guard.py   # 11/11 pass, exit 0
```

Env: `LLM_URL`, `LLM_MODEL` (optional), `MCP_GUARD_PORTS`.

## Non-AI controls that matter (do these regardless)

- **Fix the class, not the CVE**: validate `Host` (allow-list loopback names/ports) and `Origin`
  (reject anything not from your client's registered origin) on every loopback HTTP MCP server;
  spec-compliant servers return 403/421. Upgrade `@circleci/mcp-server-circleci` to ≥ 0.17.0.
- **Least privilege**: give agent-held tokens the narrowest scope; short-lived tokens over
  long-lived PATs; no deploy/rollback scope on tokens an MCP server holds.
- **Human approval** for destructive tools (rollback, pipeline triggers, anything with shell
  interpolation — see CVE-2026-95856: never shell-interpolate tool parameters).
- **Browser isolation**: dev machines should not casually browse untrusted sites; content
  blockers / browser isolation blunt rebinding delivery.
- **Detection**: alert on `Host` ≠ loopback hitting loopback-bound services, and on
  `tools/call` bursts from a single session right after `initialize`.

## Files

- `check_local_mcp.py`, `triage_mcp_logs.py` — the tools (stdlib only)
- `samples/config_exposed.json`, `samples/config_benign.json` — fake-token configs (test data only)
- `samples/log_rebinding.jsonl`, `samples/log_benign.jsonl` — synthetic logs
- `tests/test_guard.py` — 11 checks incl. a live Host-blind HTTP server on loopback (our own machine)