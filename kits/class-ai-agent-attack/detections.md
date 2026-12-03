# Class-wide detections (behaviour, not one CVE)

## Sigma (web request bursts / headless-browser patterns)
```yaml
title: Suspicious machine-speed request burst (AI-agent style intrusion)
logsource:
  product: webserver
detection:
  selection:
    src_ip|count: '>= 1000'
    timeframe: 60
  condition: selection
level: high
```
```yaml
title: Headless-browser / automation user-agent on sensitive endpoints
logsource:
  product: webserver
detection:
  selection:
    user_agent|contains: ['python-requests','Playwright','Chromium','HeadlessChrome','mitmproxy','curl/']
  condition: selection
level: medium
```

## Hunt queries (logs)
- Per source/asn: requests/min > 1000 over 60s (per IP, per disposable ASN).
- User-agent in ['python-requests','Playwright','HeadlessChrome','mitmproxy','curl'] AND endpoint in ['/', '/.well-known/', '/api/', '/openapi.json'].
- sts:GetCallerIdentity / GetCallerIdentity-like bursts from unknown apps.
- CT-log/passive-DNS lookups by own CI/CD (recon prep indicator).
- OTP signup clusters followed by /connector, /mcp, /secrets, /storage probing.

## Behavioural hunt (SSH/auth logs)
- Anonymous signup -> token -> authenticated connector access within 15 min.
- Git history fetch (git cat-file --batch-all-objects / git log -p --all) against public repos.
