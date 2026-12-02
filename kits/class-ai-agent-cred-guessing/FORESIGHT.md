# Class: Password/credential guessing against machine/automation (AI-agent) accounts

## Pattern
Internet-facing SSH/login services are being scanned and guess-logged by bots. Recent material highlights SSH bots guessing passwords for **AI-agent accounts** and automated brute-force against machine identities. Bots (Go-based, per SANS honeypot) log in with weak passwords, probe, mine, or test privileges.

## Why more is coming
- Agents/automation multiply non-human identities with static passwords (shared, reusable, human-like).
- Adversaries automate reconnaissance against these identities; each new machine account is a fresh guessing target.
- AI-authored credential lists and spray techniques raise the hit rate.

## Which products/components likely next (confidence)
- Other SSH-exposed Linux/IoT/edge fleets (high).
- Automation/agents with static SSH keys/passwords (high).
- NAS/edge routers/industrial controllers with default or weak creds (high).
- Web/API services with password-auth accounts for agents (medium).

## Early-warning signs
- Repeated auth failures from single/rotating IPs, `SSH-2.0-Go` / Go clients, sub-second sessions, failures then success then disconnect.
- Honeypot/log patterns: label-formatted recon dumps (UNAME, ARCH, CPU_MODEL, GPU).
- Privileged `sudo`/`sudo -S` attempts with a guessed password.

## What to do NOW
- Disable password auth; key-only SSH, hardware/ephemeral keys, per-agent accounts with least privilege.
- Rate-limit, block-list, geo/ASN filter SSH exposure; fail2ban/sshguard; move SSH behind broker/proxy.
- Monitor for Go-client SSH, bursts of auth failures, sudo -S patterns.
- Inventory all agent/non-human identities; rotate and expire shared passwords.
