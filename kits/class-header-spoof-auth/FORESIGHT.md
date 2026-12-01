# Threat Pattern: Client-Controlled Header Spoofing Against Proxy/Auth Decisions

## Pattern
Reverse proxies and auth gateways make trust/authz decisions from client-supplied headers (Host, X-Forwarded-Uri, X-Original-URL, Forwarded) instead of the actual connection state. Attackers send a spoofed header so the gateway authenticates a different path/host than the one the backend receives. The flaw is not in the proxy alone: it is a trust-boundary bug (untrusted client input used for a security decision).

## Evidence (2026)
- CVE-2026-137189: Jupyter MCP Server host-header spoof bypasses the CVE-2026-77359/GHSA-9x8x-crjq-g64h fix (pip:jupyter-mcp-server)
- CVE-2026-137182: Tinyauth Nginx authentication bypass via spoofed X-Original-URL header
- CVE-2026-40575: OAuth2 Proxy 7.5.0–7.15.1, X-Forwarded-Uri spoofing with --skip-auth-regex/--skip-auth-route
- CVE-2026-76835: OAuth2 Proxy 7.15.2–7.15.4, guard added after CVE-2026-40575 was inert in default reverse-proxy config (CVSS 9.1)
- CVE-2026-103873: Apache Camel camel-spring-ws leaks headers in outbound SOAP responses

## Why more is coming
HTTP header handling is duplicated across proxies, gateways, API gateways, service meshes, notebooks/MCP servers, WAFs. Few frameworks normalize/validate forwarding headers by default. Every time a new CVE fix is added for header trust, a second flaw in the same codebase often follows (OAuth2 Proxy twice in 2026). AI-assisted auditing will find more.

## Likely next products/components (confidence)
- MCP servers / agent tool gateways (high — same pattern breaking 2026 fixes)
- Reverse proxies and OAuth2 proxies (high — repeat vulns)
- Service meshes / ingress controllers (high — same design)
- CDN/WAF edge configs trusting X-Forwarded-* (medium)
- Any framework that re-derives "path" from a header for authz (high — class pattern)

## Early-warning signs to watch
- "fix for X" in release notes that does not disable the trust in default config
- Auth decision code paths that read X-Forwarded-*, X-Original-URL, Host, Forwarded
- skip-auth / exempt-path rules implemented as string/regex match on unvalidated headers
- New MCP/tool-gateway projects (fast-moving, thinly tested)

## What a team should do NOW
- Reject/log requests with untrusted forwarding headers from untrusted clients; only accept them from known proxies.
- Audit every auth decision path for header-derived path/host/role (grep codebase for X-Forwarded-, X-Original-, Host, Forwarded).
- Disable --skip-auth-regex/--skip-auth-route or restrict to exact paths; verify fix works in default config.
- Add detection: alert on requests whose Host/X-Forwarded-Uri disagree with the actual request target.
- Inventory all proxies/gateways/MCP servers and check versions against CVE list.
- Turn on verbose access logging of spoof-prone headers; monitor for disagreement patterns.
