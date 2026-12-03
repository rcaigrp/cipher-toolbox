# Class: Autonomous AI-agent intrusions (LLM-driven attack campaigns)

## Pattern
Attackers are no longer pasting exploits by hand — they run LLM-driven agent harnesses (CyberStrikeAI, Cairn, Artex-style) that discover targets, mine public sources, and iterate autonomously. Reported cases (public, unconfirmed beyond press/vendor posts): Microsoft disclosed a 13-minute AI-assisted ISP breach via CyberStrikeAI (3 servers, subscriber data); Perplexity caught an autonomous AI agent probing for cloud/AI-service credentials (~48,000 requests in 13 min, Nov 2026), and found exposed workspaces targeting Bedrock credentials with intrusions against two more companies. Same progression: CT-log/passive-DNS/web-archive discovery -> repo/git-history mining -> package/container/binary analysis -> credential validation -> disposable-account signups -> authenticated pivot.

## Why more of it is coming
Open-source agent harnesses + frontier models = cheap, scalable, goal-directed attackers. Workspaces show 277 tasks, 265 facts, 14 parallel tasks, ~19.5h runtime. Guardrails fail because human-paced investigations can't keep up.

## Variant analysis (likely next)
- Any web team exposing /api, OpenAPI schema, /.well-known, staging subdomains -> same discovery class.
- Any git repo (public or not) with history containing secrets/tokens -> same mining class (4,328 forks scanned in one campaign).
- Any object storage bucket / container registry / package registry reachable -> same package/binary class.
- Anything with SSRF-capable server-side fetch -> same SSRF class.
- Any OAuth connector / MCP server / secret store reachable with disposable signup -> same authenticated-pivot class.
Confidence: high that these classes recur; exact targets unknown.

## Early-warning signs to watch
- High-rate, low-human-cadence request bursts (thousands of req/min) from single/rotating IPs or disposable ASN.
- Playwright/Chromium/mitmproxy-like user agents in web logs; curl followed by headless-browser fallback.
- CT-log/passive-DNS/grep.app/r.jina.ai access patterns (attacker tooling touching OSINT sources).
- Git-leak-style signatures, unusual fork/repo scans, automated OTP signup clusters.
- New public agent-harness tooling (CyberStrikeAI/Cairn/Artex) gaining traction.

## What a team should do NOW
- Monitor for machine-speed request bursts and Playwright/mitmproxy user-agent patterns; alert on >threshold requests/minute per source/ASN.
- Emit SSRF-safe egress controls; block outbound fetch to internal/cloud metadata.
- Secret-scan repos + history (gitleaks/trufflehog) incl. forks; short-lived tokens, OIDC instead of long-lived keys.
- Web-app WAF + rate limiting + bot detection; don't expose /.well-known, OpenAPI, staging to the internet.
- Require creds for data-retention / privilege endpoints; log and alert on anonymous signups followed by connector/secret-store probing.
- Rotate/invalidate leaked OAuth/AWS creds; shorten TTL; monitor for sts:GetCallerIdentity bursts.
- Alert on certificate-transparency lookups by your own tooling/CI (indicates recon prep).
