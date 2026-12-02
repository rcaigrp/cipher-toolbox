# Class: AI-agent kit/plugin/MCP supply-chain abuse

## Pattern
AI coding/agent tools let a third-party "kit"/"extension"/"MCP server" arrive from a repo (auto-update, install on project load) and run with the agent's environment — including stored/proxied credentials, API keys, host paths. Two recent incidents/advisories:
- Docker Sandboxes CVE-2026-136998 (NVD, published 2026-12-01, CVSS 5.6 MEDIUM, CWE-863): versions since 0.43.0 before 0.55.0 recorded approved credential destinations but did not enforce them during proxy substitution for third-party kits. An attacker-controlled kit could reuse an existing service binding while changing its injection destination → host proxy disclosed a stored provider credential to an attacker-controlled host. Fixed in 0.55.0.
- Kilo server (Full Disclosure 2026-12): runs repo-supplied plugin/MCP code on project load; CWE-829, CVSS 7.8.
- Related: ZDI-26-026 MetaGPT deserializace untrusted data RCE; ZDI batch items covering parsers; MCP tool poisoning.

Why more is coming: every agent product (Docker Sandboxes, Codex-style tools, Kilo, Aider, Cursor, Cline, OpenCode, Claude Code plugins, MCP servers) is moving toward "repo ships code/config that runs in-agent". The class is: **untrusted third-party content executes with ambient agent credentials and tools**.

Likely next (confidence):
- Other sandbox/runner products with credential-proxy features (high confidence they have the same hole — none enforce injection destinations).
- Agent-plugin registries (high): any marketplace where remote code loads without signed/verified provenance.
- MCP servers handling tokens with weak destination pinning (high).
- Package managers / AI SDKs that auto-install tool configs from the repo (medium).

Early-warning signs:
- Release notes mentioning "kit", "sandbox", "proxy substitution", "credential destinations", "plugin load".
- CVE/GHSA with CWE-829 (untrusted code from untrusted source) or CWE-863 (missing authorization) in agent products.
- Full Disclosure/GitHub advisories on "loads repo config on open".
- Observing agent systems calling new outbound hosts on first project load.

A team should do NOW:
- Inventory: which agent/sandbox products are deployed; version-pinned and patched (Docker Sandboxes ≥ 0.55.0; Kilo >= fixed version).
- Require signed/verified kits or pin and review lockfiles; disable auto-update of kits; never load repo-supplied code in untrusted repos.
- Disable MCP/plugin auto-load on project open; require explicit operator approval.
- Monitor outbound proxy destinations; alert on unexpected destination changes.
- Least privilege: agent identity should have no ambient production credentials; rotate stored provider keys after any kit-load incident.
