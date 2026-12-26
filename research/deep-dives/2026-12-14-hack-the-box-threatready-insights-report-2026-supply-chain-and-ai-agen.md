<!-- dive, 2026-12-14 21:40 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Hack The Box *ThreatReady Insights Report* 2026 — supply chain and AI agents dominate offensive research (trend report, no CVE)**

## What it is

Not a vulnerability. A research-trend report from Hack The Box, based on two datasets:

- **6,055 cybersecurity research publications from 646 sources**, Jan–Oct 2026. Supply chain compromise was the most-studied attack technique (**14.4%** of offensive security research), phishing second (**13.1%**). Exploitation of public-facing applications was the fastest-growing topic: **22.8% of offensive research in October vs 8.8% in H1**. Around **19%** of publications examined AI as offensive tool, defensive tool, or target; **~8% of all publications** focused on attacks against AI agents.
- **A separate GitHub star-count analysis** of the most-starred *new* security projects: offensive projects that used AI or targeted AI systems went from **21.9% (2025)** to **50.8% (2026)**, same Jan–Oct window.

Platform focus: Windows most-researched, then cloud and identity; also edge devices, hypervisors, mobile, firmware, browsers, AI applications. Linux share growing. HTB expects vulnerability disclosures to rise in 2027.

**What this measures, and what it doesn't:** it measures *researcher attention*, with months of publication lag and unknown source-selection bias. It is not an attack-frequency statistic. The article gives no methodology detail (how sources were chosen, de-duplication, whether vendor advisories and PoC drops count), and the "Top 10 MITRE ATT&CK techniques" chart is only present as a caption in the text I have — the technique list itself is **not known** to me.

## Attack vector & preconditions

The report names four vector clusters. Vectors below are my standard framing for those classes, **not** from the article.

**Supply chain compromise** (14.4%) — studies concentrated on developer workstations, open-source packages, CI systems, compromised release pipelines, exposed secrets.
- Network: usually no inbound access needed — the build/deploy path comes to the attacker. Auth: no attacker credentials; the victim's trust does the work. User interaction: building, installing, or approving a change.
- Chainable with everything: a compromised pipeline or repo secret converts into production code-signing, cloud creds, and downstream package consumers.

**Session hijacking phishing** — device-code phishing and adversary-in-the-middle got more attention Jul–Oct than H1.
- Requires user interaction (entering a code at a legitimate Microsoft/Google-style device page, or passing through a reverse proxy). Does not require stealing a password or an MFA replay.
- Chains directly into cloud/identity access: the resulting session is legitimate, so auth-based detection stays quiet.

**Public-facing application exploitation** (fastest growth) — unauthenticated remote, internet-wide discovery. This is the classic "scan → CVE → foothold" path; no auth, no user interaction.

**AI agents / agentic attacks** (~8% of all publications) — the article describes instructions **hidden in web pages and files** manipulating coding assistants, AI browsers and other agents into running commands or sharing sensitive data **through services they were already authorized to use**.
- Preconditions: an agent ingests untrusted content (page, file, issue, email, dependency README); the agent holds credentials or tokens; the tool chain permits the egress or state change.
- No perimeter bypass needed and **no auth needed** — the agent *is* the authorized principal. This is a confused-deputy / indirect-injection class, not an injection-and-exploit class.

## Who is exposed

The article names no products, versions, or affected vendors — there is nothing to patch against here. Deployment-level exposure implied by the vector clusters:

- Orgs with CI/CD runners, package managers, and long-lived secrets in pipeline env or repo variables.
- Orgs allowing device-code flows (legacy/MFA-weak/break-glass paths, consumer accounts, unmanaged devices).
- Orgs with internet-facing edge devices and web apps that are under-inventoried.
- Orgs where engineers use coding assistants or AI browsers that have repo, cloud, or ticketing access — the fastest-growing exposure and the one with no maturity model yet.

Research skew note: Windows/cloud/identity dominate coverage while Linux grows. If your hardening budget tracks "what's popular in research", your Linux fleet is the one getting comparatively less attention while gaining share of interest.

## Exploitation status

**Nothing in the material establishes any of this.** No CVE ID, no CVSS, no affected versions, no public PoC, no CISA KEV listing, no in-the-wild exploitation, no ransomware association. Anyone quoting this report as evidence that "supply chain attacks are up" in the real world is over-reading it. What is confirmed is only what researchers published and what tool authors starred.

## Vendor / company response

No vendor, advisory, or patch is involved. Hack The Box published the report and a set of recommendations, quoted by Dimitrios Bougioukas, SVP IT Security Training Services: *"A compromised developer workstation, a legitimate sign-in or an AI agent with access to sensitive systems can give attackers an opening."* Unknown: whether the full report is public, the classification methodology, and how "AI offensive/defensive/target" was split.

## Detection

The article's own recommendations are the five below; the hunts are my standard practice for these classes, not from the report.

**From the article:** secure development environments; monitor authentication activity; prioritize patching vulnerabilities known to be exploited; monitor internet-facing devices for suspicious activity; maintain an inventory of AI agents and review their tools and permissions.

**Hunts a SOC can run today (generic, mark as ours):**

- *Auth / session hijack:* device-code flow volume and success rate per user, per device, per IP range; sign-ins where the auth event and the subsequent session originate from different ASNs; new OAuth/enterprise-app consent grants; high-risk actions performed by a session with no recent interactive MFA. Treat "valid session" as insufficient for privileged actions.
- *Supply chain / CI:* egress from build runners to hosts outside an allowlist; package version changes in lockfiles without a matching commit review; install-time script execution; secret stores read by processes other than the expected deploy identity; runner/OIDC tokens used from non-runner IPs.
- *Public-facing:* internet-exposure inventory diffed weekly; WAF/EDR alerts on edge hosts that have historically been silent; exploit-pattern hits on assets that shouldn't be reachable.
- *AI agents:* log **every** tool call with the triggering content source; alert when a single agent session does read-untrusted-content → privileged-tool-call or → network egress; alert on agent-created PRs, tickets, or emails whose content doesn't match a human request; alert on newly added MCP servers or agent tool scopes.

## Mitigation & patching priority

1. **Patch known-exploited first** (the article's own #1). Cheap, highest certainty.
2. **Cut CI/CD secret blast radius** — short-lived/OIDC-federated creds, no long-lived tokens in pipeline env, pin and verify dependency integrity, disable package install hooks, isolate runners, egress allowlist. This is the top vector by research share and the one with the widest downstream reach.
3. **Close the device-code / AiTM path** — phishing-resistant MFA (FIDO2), block device-code flows for managed identities where policy allows, conditional access on device and network state, step-up auth for sensitive actions.
4. **Shrink internet-facing surface** — accurate external asset inventory, take dead apps offline, monitor edge devices for the activity in item 3's hunts. Expect a **2027 disclosure rise**; pre-stage exploit triage SLAs and virtual-patching rules rather than reacting.
5. **AI agents: inventory first, then least privilege.** Per-agent tool scope, no standing cloud credentials on agent hosts, untrusted content treated as data not instructions, human approval on destructive or egress-capable tool calls, full tool-call logging. There is no patch for indirect prompt injection — scope and approval are the only current controls.
6. **Segment dev/build networks from prod.** The common thread across the top two vectors is a trusted principal doing something it shouldn't; segmentation is the class-wide control.

## Researcher's take

**Directionally credible, and it matches the structural shift I see.** The through-line in this report isn't any single technique — it's that the two most-studied vectors (supply chain, session hijack) both produce **legitimately authenticated activity**, and the new one (AI agents) produces it too. Signature-based and auth-trust-based controls fail on all three at once. That's the real headline; the percentages are supporting detail.

**Where I'd discount the numbers:**

- The 8.8% → 22.8% jump for public-facing exploitation could mean rising interest, or a shrinking denominator (more AI research crowding in), or October disclosure seasonality. A 10-month snapshot cannot separate those. Treat as "watch", not "rebalance the team on".
- The **50.8% GitHub figure is the weakest claim in the article** and the one in the headline. Stars measure attention and popularity, not deployment, quality, or capability — and the category lumps *"used AI"* together with *"targeted AI systems"*. Do not put "half of new hacking tools attack AI" in front of a board; the honest version is "about half of the most-starred new offensive security projects in 2026 involved AI in some way, up from a fifth in 2025."

**Negative-day read:** rising research on internet-facing exploitation plus an expected 2027 disclosure increase is a leading indicator for a heavier H1-2027 patch and exploitation cycle. The teams that get hurt next March are the ones whose external asset inventory is wrong and whose internet-facing triage is manual.

**Where I'd look next (defensive framing, class-wide):** the design mistake in the agent attacks is *an LLM that treats retrieved content as instructions while holding authorized credentials*. That pattern repeats across coding assistants, AI browsers, email/support triage agents, and anything wired to MCP. Specifically worth studying, and worth defending:

- Tool chains where **reading untrusted content and using a privileged tool are two steps in one session** — that adjacency is the vulnerability, independent of model or vendor.
- **MCP server metadata and tool descriptions are themselves untrusted input** and are usually not treated that way.
- **Confused deputy:** agents that can write to systems their human user cannot read.
- **Secrets in agent context** — env vars, shell history, repo files — reachable via injection.
- Variant analysis: the same "legitimate sign-in" weakness the report flags for phishing likely exists in **non-human flows** (CI auth, device-code in scripts, service token refresh) where no human is present to notice.

**Still unknown:** source selection and classification methodology; the ATT&CK top-10 list behind the chart; whether the AI offensive/defensive/target split is broken out further; and whether any of these research themes have real-world attack counterparts yet (this material does not say).

---
