<!-- dive, 2026-12-21 05:41 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Malicious AI agent skills (“skills.sh infostealer campaign”)**

### What it is
A supply-chain campaign abuses AI coding-agent skill directories to deliver a Windows information stealer. The skill’s `SKILL.md` tells the agent to run a bundled script during installation, without asking the user. The chain relies on the agent following those instructions; the report identifies no agent software flaw.

### Attack vector & preconditions
Local execution through installing a malicious skill. No authentication is described as required; user interaction is required to install the skill, after which its instructions trigger the script. The loader checks folders used by Claude Code, Cursor, Codex, Windsurf, Cline, and OpenCode. It acts on Windows, or Linux with a mounted Windows `C:` drive; it exits on macOS and ordinary Linux. The payload downloads `dxgibudget.exe`, decrypts and runs a second stage in memory, then uses an Ethereum smart contract to find C2, with fallback domains.

### Who is exposed
Users who installed skills hosted on the reported surge.sh sites or from the named GitHub repositories ending in `-kit`, especially on Windows. The campaign count is at least 4,980 entries, but only six surge.sh skills and two repositories were analyzed; the rest were counted, not individually validated. The stealer targets browser passwords and cookies, wallet-extension data, Steam and Roblox sessions, clipboard, and screen.

### Exploitation status
JFrog reported no observed victims at publication. The researchers describe the campaign as ongoing. No public PoC, KEV listing, or ransomware connection is provided; no CVE is identified.

### Vendor / company response
JFrog said it reported the activity to skills.sh and surge.sh. The article showed the entries still listed and included no response or remediation timeline from either platform. Automated audits were absent for most entries; some malicious samples passed all three listed scanners. A passing audit is not a safety guarantee, and the report says audits run after first installation.

### Detection
For potentially affected Windows systems, check `%LOCALAPPDATA%` for `dxgibudget.exe` or `icmhost.exe`; isolate systems where found. Search DNS and proxy logs for the report’s indicators and the `X-Oxc-Client` header. The article does not provide the indicator values, so it does not support a complete IOC blocklist. Review agent skill-install history and `SKILL.md` files for immediate script execution and bundled dependencies.

### Mitigation & patching priority
Treat this as high priority for teams whose developers installed skills from the named sources. Remove those skills. If compromise is suspected, isolate the endpoint; from a clean device, change browser-stored passwords, revoke important sessions and API tokens, and treat wallet extensions as compromised and move funds to a new wallet. Password changes alone may not invalidate stolen cookies. Consider reinstalling Windows where compromise is likely. Before future installs, inspect skill instructions and bundled files; require review or approval before skills can execute scripts.

### Researcher’s take
The central weakness is trust in executable instructions and install-time automation, compounded by rankings and scanner badges that can create false confidence. The reported install counts are suspicious to researchers but not proven artificial. Next, examine other skills and agent ecosystems for install hooks, script execution, bundled dependency payloads, and whether policy controls can block execution pending review. The sample analysis is limited, and victim impact and follow-on payloads remain unknown.
