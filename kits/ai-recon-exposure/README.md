# AI-driven Recon Exposure Triage

This tool helps teams assess their exposure to **AI-driven reconnaissance attacks** — where attackers use LLMs or other AI systems to automatically scan and profile public-facing assets for vulnerabilities.

## Threat Summary

Attackers now use AI tools to automate external recon, identifying exposed assets like:
- Public APIs with weak auth
- Tools with version info in URLs or headers
- Public repos containing credentials
- Systems with no rate-limiting
- Assets with invalid or missing TLS certs

These are all low-hanging fruit that an attacker's AI can find and exploit much faster than a human. The tool evaluates your posture based on:
1. **Asset-level signals** (exposed, auth, rate limit, SSL, version disclosure)
2. **Org-level signals** (executive emails in public profiles, tech stack in press releases)

## How It Works

- Reads a JSON input describing your external exposure posture
- Scores each asset based on known risk factors (see `triage.py`)
- Flags assets scoring ≥60 or if auth/rate-limit are unknown on a publicly exposed asset
- Uses an LLM to suggest defensive actions (if LLM_URL is set)
- Exits 1 if any high-risk items exist

## Usage

```bash
python3 triage.py --rules-only --file sample/benign.json
python3 triage.py --file sample/risky.json
```

To enable LLM review:
```bash
LLM_URL=http://localhost:8080/v1 python3 triage.py --file sample/risky.json
```

## Sample Inputs

- `sample/benign.json`: assets with good posture (exit 0)
- `sample/risky.json`: high-risk assets (exit 1)

## Defenses

- Enforce auth at the edge for public assets
- Rate-limit all externally exposed APIs
- Remove version info from URLs or headers
- Audit public repos for credentials
- Minimize executive exposure on LinkedIn/press sites
