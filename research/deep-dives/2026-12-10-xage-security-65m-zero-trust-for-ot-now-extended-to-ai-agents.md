<!-- dive, 2026-12-10 03:23 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Xage Security $65M — zero trust for OT, now extended to AI agents**

*This is a funding announcement, not a vulnerability. No CVE, no affected versions, no exploitation. I'm keeping the requested headings but repurposing them: the security-relevant content here is the control class Xage is selling into and what a team should verify before it buys or before it ships agents.*

## What it is
Xage Security (Palo Alto, CA) raised **$65M in equity**, led by **GI Partners**, taking total funding to **$155M**. Existing investors Piva Capital, SAIC and Aramco Ventures participated; **Academy Ventures** is new. Sendil Rajendran (GI Partners) joins the board. Proceeds go to product development, federal and channel growth, and expansion in Europe, the Middle East and Asia.

The product pitch: **Fabric**, a platform combining privileged access management, secure remote access and microsegmentation, aimed at critical infrastructure (pipelines, power grids, factories) where equipment can't be taken offline for patches. Access policies apply to people, machines, applications **and AI agents**. Company claims (self-reported, unaudited): ARR more than quadrupled in 2026; cash-flow positive and GAAP profitable. CEO **Duncan Greatwood**'s blog post frames AI agents like industrial automation — sequences of actions with limited human oversight — so controls mean naming which tools/databases an agent may reach and granting permissions **only for the duration of a task**.

Background in the piece: SAIC became a strategic investor/partner in the **2023 $20M round**; in **2021** Xage won a contract to help utilities grant emergency crews *temporary* access to grid systems during restoration.

## Attack vector & preconditions
N/A for this item. The *control gap* being addressed is the real vector class: an agent (or an attacker who compromises one) inherits whatever credentials and network reach its host and tool config grant. Preconditions for abuse are mundane — a long-lived service account or API key readable by the agent, an egress path from the agent host to an internal system, tool allowlists enforced client-side rather than at a broker, and no expiry on issued scopes. In OT, the aggravating factor is that you cannot patch your way out: the access layer *is* the compensating control.

## Who is exposed
Not a product population. The exposed population is **any organization deploying LLM agents against internal tools or OT/IT systems** — industrial operators, utilities, federal agencies, and enterprises with agent pilots wired to databases, ticketing, code repos, cloud APIs. Xage's addressable set per the article: critical infrastructure operators, plus its federal and channel motion (SAIC, Aramco Ventures, DOE/utility contracts).

## Exploitation status
None. No CVE, no PoC, no KEV listing, no in-the-wild activity tied to this announcement. Treat any claim linking Xage to an incident as unsupported.

## Vendor / company response
N/A — this is the vendor's own announcement. Claims to treat as **unverified marketing until tested**: that policy coverage genuinely extends to AI agents (the article does not say whether agent support is GA, beta or roadmap), and that the platform brokers *all* agent traffic. No valuation disclosed. No absolute ARR figure disclosed.

## Detection
Nothing detectable in this item. Standard-class hunt ideas for agent/service identity sprawl, all readable from normal IdP, EDR and proxy logs:

- **Inventory drift:** enumerate every non-human identity (service accounts, workload IDs, API keys, OAuth client credentials) that has called an internal API in the last 30 days; compare against the approved agent/tool registry. Anything unlisted is your exposure list.
- **Non-expiring credentials:** query for secrets with no rotation or expiry recorded, filtered to hosts that run automation/agent frameworks. This is the single highest-yield finding in this class.
- **Scope outside window:** alert when a just-in-time elevation or temporary-access grant is used outside its issued duration or outside an approved change/restoration window.
- **Broker bypass:** on agent hosts, look for direct outbound connections to internal subnets or SaaS APIs that do *not* traverse the policy enforcement point. If the control is optional, it will be bypassed.
- **First-seen agent behaviour:** baseline which tools each agent normally calls; alert on a new tool, a new data store, or a destructive operation (delete, disable, bulk export, firmware/PLC write) from an identity that has never done it.

## Mitigation & patching priority
No patch to apply. Actions, in order:
1. **Inventory agents and their non-human identities.** You can't scope what you haven't listed.
2. **Kill long-lived credentials.** Short-lived, per-task tokens; revocation that actually works on task end.
3. **Enforce authorization at a broker, not in the agent's config** — tool/database allowlists that the agent cannot rewrite.
4. **Segment agent hosts** so a compromised agent reaches only the systems in its allowlist; in OT, enforce at the network layer because patching isn't an option.
5. **Human approval for irreversible actions** (destructive DB ops, control-system writes, mass communications, payments).
6. **Log agent actions as attributable identities**, not "system", or forensics will be impossible.
7. **Watch break-glass paths.** Xage's own 2021 utility work — temporary access for emergency crews — is the pattern attackers most want. Audit and time-box every emergency-access workflow.

## Researcher's take
The interesting part isn't the money, it's the thesis: Greatwood's comparison of AI agents to industrial automation is the correct framing, and it's a better one than "AI agent = new user". Both are **semi-autonomous actors executing action sequences with limited oversight**, which means the control that works is least-privilege + time-boxing + segmentation, not more sophisticated authentication. If agent authorization converges on OT-style policy brokers, the OT/ICS zero-trust vendors have a genuine head start, and the $65M plus SAIC/Aramco distribution says they intend to spend it there.

Skeptical notes: ARR-quadrupled and GAAP-profitable are self-reported; the agent-coverage claim is a marketing claim until someone tests whether the enforcement point is mandatory; "AI agent security" is also an over-funded category (F5's Zenity acquisition per earlier reporting), so expect category hype and expect buyers to over-rate what a policy broker does for an agent that can simply be told to use a different tool. A broker controls *reach*, not *reasoning*.

**Where a bug hunter or red team reviewer would look next in this class** (defensive review questions, not an attack plan): Is the tool allowlist enforced server-side or in client/agent-readable config? Can issued scopes outlive their stated task duration, or is expiry advisory? Can an agent read the credential store it later uses? Are agent actions logged with a distinct identity or flattened into a shared service account? Does the enforcement point fail open? Do temp-access/break-glass workflows self-expire, and are they logged separately from normal access? Those are the four or five design mistakes that will produce the same class of finding across every agent-auth and just-in-time-access product, and each is testable in a lab against your own deployment.

**Prepare now:** the agent inventory + non-human identity audit above. It costs nothing, needs no vendor, and it is the prerequisite for both buying this class of product and answering the question your auditors will ask in 2027 — which identity did the action, and was it allowed at that moment.
