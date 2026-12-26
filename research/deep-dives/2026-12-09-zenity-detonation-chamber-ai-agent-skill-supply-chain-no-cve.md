<!-- dive, 2026-12-09 07:00 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Zenity Detonation Chamber (AI agent skill supply chain — no CVE)**

Note up front: this is a vendor product announcement, not a vulnerability disclosure. There is no CVE, no advisory, no affected-version list in the material. Everything below separates what the article states from my read on the class.

## What it is

Zenity added **Detonation Chamber** to its platform and expanded **Software Package Protection**:

- **Detonation Chamber** — instead of statically scanning a skill's contents, it *executes* the skill with a real AI agent in an isolated environment and watches behaviour. Per the article it evaluates three phases (installation, loading, use) and monitors processes, file activity, network communications, tool calls and interactions with the LLM. Output: a verdict with traceable evidence, associated threat intelligence, a per-phase attack-chain breakdown and a plain-language behaviour summary. Built on technology from **AI Total**, which the article says is Zenity Labs' free threat-intel service announced in August 2026.
- Enterprise features claimed: private in-account evaluations with RBAC over submissions/reports; audit trails for skill uploads and report access; API access to put skill evaluation into engineering workflows; optional integration with an organisation's existing **Socket** threat intelligence.
- **Software Package Protection** — previously blocked known-malicious packages; now also blocks package versions with known vulnerabilities per org policy. Custom policies by severity, specific CVEs, risk scores and recommended action, applied to packages *and* their dependencies, in detect or prevent mode.
- Positioned alongside Zenity's existing **MCP Gateway** (governs which tools agents may call) as a combined skills/tools/dependencies story.

CEO Ben Kliger's framing, which is the actual thesis here: agents already inside the perimeter can be used as a **C2 vehicle**, and the components they read and write — skills, MCPs, documents, web pages — can be compromised with malicious content.

## Attack vector & preconditions

No specific attack is documented in the material. The threat model implied by the vendor and consistent with the class:

- **Entry**: a malicious or later-compromised agent skill, MCP server, or dependency package that the agent installs or loads; or poisoned content the agent ingests (document, web page) that steers it into installing or executing something.
- **Preconditions**: an enterprise agent with permission to load skills or install packages mid-session, network egress from the agent host, and tool access backed by real credentials. The article's core point is the ordering problem — an agent can pull and *act on* a new dependency inside a single session, before any human review.
- **Network/local, auth, interaction**: attacker side is remote and requires no user interaction beyond "use the agent"; the victim side is whatever privileges the agent's tooling carries. That privilege set, not the agent, determines blast radius.
- **Chainable with**: prompt injection via ingested content (the article explicitly names skills, MCPs, documents and web pages as write/read surfaces), tool-call abuse against whatever credentials the agent holds, and ordinary typosquat/vulnerability supply chain into the packages the agent resolves.

## Who is exposed

The exposure is not a Zenity bug — Zenity is the control. Exposure sits with enterprises running AI agents that can load third-party skills, connect MCP servers, or install packages at runtime: agentic IDEs and CLIs, internal agent platforms, and anything wiring skills into workflows with live credentials. The article names **no product versions, no customer counts, no deployment specifics**. Zenity's own platform version requirements are not stated.

## Exploitation status

Unknown and undocumented. The material references no CVE, no CISA KEV entry, no public PoC, no in-the-wild incident and no ransomware use. "A new type of malware in the enterprise" is the CEO's characterisation, not evidence presented in the article. Treat as forward-looking positioning until someone publishes observed telemetry.

## Vendor / company response

Zenity's response is a product, not a patch. Timeline visible in the material: AI Total announced August 2026 (free threat intel service), Detonation Chamber and expanded package protection announced 2026-12-09. No pricing, no rollout date, no independent evaluation, no detection statistics, no benchmark against static scanning. Ownership/corporate context for Zenity is not stated in this material — don't infer any.

## Detection (generic for this class — not from the article)

Standard telemetry worth having regardless of tooling:

- Package manager logs on agent hosts: every install event with package name, resolved version, requester. Alert on installs where the resolved version is newer than the last one pinned in the project (freshly published version pulled mid-session is the classic swap).
- Egress from agent runtime containers: allowlist outbound; alert on any agent-host connection to a package registry, paste site, or unclassified host during a session.
- Filesystem watch on the agent's own skill/plugin/config directories for writes by the agent process — a skill writing to another skill is how this class self-propagates.
- Tool-call audit log: every call with tool name, arguments, calling skill, session id. Alert on a skill calling a tool it never called before, or calling tools outside its declared set.
- Skill/MCP inventory diff: alert when a newly added skill or MCP server appears in an agent's config that isn't in the approved inventory.

## Mitigation & patching priority

Nothing to patch. Defensive actions I'd take, in order:

1. Inventory every agent's installed skills, connected MCP servers, and auto-resolved dependencies. If you can't answer "what can this agent install and run," that's the first gap.
2. Block on-the-fly installation of packages and skills in production agents; require a staged review path with an API gate (this is exactly the gap the Detonation Chamber API is aimed at).
3. Pin dependency versions and resolve against an internal mirror, not directly against public registries.
4. Run any third-party skill you don't own in an isolated environment first — that's the control Zenity is selling, and you can approximate it with a sandbox and egress logging today.
5. Least privilege on agent tool credentials: scoped, short-lived, no standing admin tokens. Assume a skill you approved later turns hostile.
6. Enable detect-mode policy on package vulnerability rules before flipping to prevent, to measure breakage first.

## Researcher's take

The problem statement is real and under-controlled: agent skills are installable code that runs with the agent's privileges, and the review cycle is human-speed while the install is session-speed. That mismatch is the vulnerability, and no amount of static scanning fixes it — a skill can fetch its second stage at load time, which is precisely why dynamic evaluation is the right direction.

Where a bug hunter would look next in this class:

- **Load-time fetchers**: skills that pull remote content, prompts or code after approval. Anything that changes behaviour post-review is the highest-value target.
- **Installer hooks**: postinstall/preinstall scripts in skill or MCP packages, and what they can reach from inside the agent's environment.
- **Skill-to-skill writes**: whether one skill can modify another skill's manifest or files — that turns one bad package into a persistent, self-propagating infection.
- **MCP tool-description and metadata injection**: descriptions and parameter docs are text the model reads; hostile text there is an injection surface that never appears in code review.
- **Version-range resolution**: registry confusion and typosquatting against the ranges agents auto-resolve, and the window where a newly published vulnerable version gets pulled automatically.
- **The LLM channel as exfil**: whether observed "behaviour" tooling can distinguish a skill legitimately passing data to the model from one leaking it out through prompt content.

Negative-day angle: watch for silent additions to skill and MCP registries (re-publishes, new maintainer commits on existing packages), and for other agent-platform vendors shipping equivalent runtime evaluation — that would confirm the class is being taken seriously rather than only marketed.

Scepticism to carry: "unified approach", "verdict supported by traceable evidence" and "new type of malware" are vendor framing. No independent validation, no detection numbers, no attack samples are cited. Evaluate against your own telemetry before believing the coverage claims.
