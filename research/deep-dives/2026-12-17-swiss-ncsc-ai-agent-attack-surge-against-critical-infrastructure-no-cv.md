<!-- dive, 2026-12-17 02:49 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Swiss NCSC: AI-agent attack surge against critical infrastructure (no CVE in this item)**

## What it is
A national-CSC volume warning, not a vulnerability disclosure. Switzerland's NCSC says critical-infrastructure operators filed **101 attack reports in the first two weeks of December, vs 82 in all of November and 47 in October**, with November already "more than twice the monthly average." The NCSC attributes "at least part of the current volume" to AI agents — explicitly *not* systematically recorded — and says the attacks almost certainly used **free, open-source agentic offensive frameworks (AOFs): Artex, CyberStrikeAI, PentAGI**, to exploit **known** vulnerabilities "at machine speed, on a large scale and at minimal cost," rather than inventing new techniques. Corroboration in the same article: UK cyber agency warned last month of a "marked rise" in AI-assisted attacks since September; the FBI issued an alert on Artex use by cybercriminals and nation-states against government agencies and "dozens of critical sectors worldwide"; CISA said earlier this month it had been responding to **numerous incidents** involving such tools at government bodies and critical-infrastructure operators.

Two numbers to handle carefully: the NCSC found evidence of **more than 1,000 incidents involving AI agents** and notified **17 affected Swiss companies** — it did not say where the rest occurred or what the denominator is. And the counts are *reports*, under a rule making Swiss operators report within 24h of discovery since 2025; part of the 47→82→101 curve may be reporting maturity and awareness, not purely attacker volume.

## Attack vector & preconditions
Nothing zero-day. Precondition is a **reachable, unpatched or unconfigured known vulnerability** on an internet-facing system, plus usually a valid credential or weak boundary somewhere. AOFs industrialise the recon→exploit→foothold chain; the human work shifts to targeting and tool selection. No user interaction implied by the material. Chainable with whatever the target already exposes (stolen creds, exposed admin panels, cloud metadata). What is **not** in the material: any specific CVE, exploit chain, initial-access vector, or IOCs — don't let anyone fill that gap for you.

## Who is exposed
Per the NCSC: no evidence particular industries are targeted, and **organisations in sectors with relatively strong security had been breached**. Operationally that means any operator with (a) internet-facing services running known-vuln software or (b) remote access paths — the usual OT/ICS vendor gateways, VPN, RDP-to-Windows, hosted control panels, and multi-tenant web apps. Version-level exposure can't be stated: the article names no product.

## Exploitation status
In the wild, per three agencies as reported. **No CVE IDs, no CVSS scores, no KEV listing, no ransomware claim, no public PoC reference in the material.** Damage so far is limited and stated plainly: some attacks exposed public personal data; **no attack caused an outage on its own** — disruption only "where systems were taken offline as a precaution." Attribution and motive: unknown. I have not independently verified the named tools' capabilities beyond this article.

## Vendor / company response
No vendor patch cycle is involved — there's no single product. The response here is the NCSC's: a published report alongside the figures urging operators to be ready to take systems offline, summarised as **"better down than pwned."** That is containment doctrine, not a technical mitigation, and it is the honest read: the agency is telling you it cannot out-detect the sweep volume.

## Detection
The NCSC's own point is that victims **can't tell AI was used**, so many attacks go unreported. Build for outcomes, not tool signatures. Standard for this class, none of it sourced to the article:

- Edge/web logs: one source hitting many distinct paths, versions or param-fuzz patterns in a short window (sweep, not browsing); 4xx→200 transitions on known-vuln endpoints.
- IdP/VPN: burst of failures followed by one success; new MFA factor, new recovery email/phone, new app password.
- Cloud control plane: access keys, roles, service principals or inbound rules created outside a change window.
- Endpoint: script interpreters (`python`, `pwsh`, `bash`) spawned by web-service or app-service accounts; suspicious child processes of internet-facing services.
- Inventory-driven: for every internet-facing asset you *know* is unpatched, alert when it appears in exploit telemetry. This is the highest-signal query available right now.
- Report anyway when unsure — undercounting is the specific failure mode the NCSC is describing.

## Mitigation & patching priority
1. **Patch internet-facing known-vuln services first.** The tools consume known CVEs; every day of patch gap is a machine-speed target list.
2. **Shrink the surface**: remove unused services, panels, and legacy endpoints; move admin interfaces off the public internet; MFA + IdP in front of all remote access.
3. **Pre-authorise offline containment**: written runbook, named decision-maker, documented blast radius — because the NCSC is effectively telling you isolation *will* be the mitigation.
4. Assume-credential-compromise hygiene: rotation, segmentation between IT and OT, least privilege, long telemetry retention.
5. Check your reporting obligation (Switzerland: 24h since 2025; equivalent rules elsewhere).

## Researcher's take
The significant change isn't "AI can hack" — it's that the **cost per target collapsed while capability stayed flat**: AOFs recycle known vulns, so attacker volume scales with the size of your unpatched, exposed surface rather than with attacker headcount. "We're not interesting enough" stops working. The genuinely worrying part is the capacity claim from the NCSC — IR teams "increasingly reaching the limits of their capacity" — because that converts a tooling problem into a triage problem you can't staff your way out of.

Scepticism to carry into exec briefings: reports ≠ attacks; AI attribution is an estimate the agency says it doesn't systematically record; and "no outages" may mean the campaigns are early and opportunistic, not that they're shallow. Unknown: which vulnerabilities, who is behind it, and where the other 1,000+ agent incidents happened.

Where a bug hunter looks next, given agents chain *known* bugs: the bug classes that survive into secondary and legacy endpoints — auth bypass on old API versions, SSRF into cloud metadata, deserialization in update/admin paths, unauthenticated upload→webshell, tenant-isolation gaps in multi-tenant SaaS. Variant-analyse across product families that share the design mistake. Negative-day: because AOFs eat N-days, **silent security fixes in release notes of internet-facing products are your best early signal** — the window between a quiet changelog line and the public CVE write-up is exactly where automated exploitation lands. Also note the defender upside: machine-speed sweeps are noisier than human attackers, which is why the inventory-driven queries above punch above their weight.

I can package 1–4 as a kit (Sigma rules for the sweep/auth/cloud patterns, an exposure-check script, dry-run-by-default containment checklist) if you want it in `kits/`.
