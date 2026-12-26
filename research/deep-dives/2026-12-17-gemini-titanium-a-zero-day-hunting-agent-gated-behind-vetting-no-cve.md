<!-- dive, 2026-12-17 01:17 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Gemini Titanium — a zero-day-hunting agent gated behind vetting (no CVE)**

## What it is

Google opened **Gemini Titanium**, a cyber-defence model, only through **Fairwind Beacon**, a new, more tightly governed tier of Google's Fairwind cyber defence program. Beacon is open to critical-infrastructure operators, allied governments, and authorised red-team / security-research providers; extra vetting and Google's strongest security controls apply. API pricing is $6/M input tokens, $30/M output tokens.

Google's reported results (all vendor-sourced, single article, no published methodology):

- **Chromium**: run through **CodeMender** on Chromium's C++ codebase — five times more verified vulnerabilities than competing models in its class, including **140 previously unknown** ones; patches better than other leading models in >97% of cases.
- **Wiz**: found an undiscovered route in a JavaScript file and chained it through an **internal proxy allowlist bypass** — first clue to full bypass in **15 minutes**, versus >370 hours by earlier agents with no top-severity finding. Wiz is putting it into production, including in **Scan for Good**.
- **Mandiant**: rebuilt nearly **99.05%** of a standalone program byte-for-byte in simulated exercises (Google's prior cyber model: <1%).
- On a nine-host test network with 37 vulnerabilities, it found **all** known privilege-escalation paths in under two hours.
- Pre-launch testers reported **>100 zero-days**, all going through responsible disclosure.
- Guardrails: CBRN controls, anti-distillation controls (blocking others training on its output); Beacon partners may configure cyber-misuse controls for authorised testing. Built to resist prompt injection — **0.3%** success against it on Gray Swan's Indirect Prompt Injection Benchmark 2.0 vs **2.3%** for Gemini 4 Neon.

**Inconsistency worth noting:** the article says "more than 100 zero-days" from the 48-hour pre-launch test but also "140 previously unknown" in Chromium. It does not reconcile the two, and does not say how the totals split by vendor or product. Treat both as unverified marketing-grade figures until Google publishes the methodology or the CVEs land.

## Attack vector & preconditions

There is no vulnerability here — the "vector" is the **access and governance model**, and the dual-use capability it implies.

- **Access**: API only, only via Beacon, only after vetting. The realistic risk path is not a bypass of Google's controls (unknown, and I have no evidence either way) but **legitimate credential misuse** — a Beacon partner pointing an autonomous agent at systems outside its written scope. Agents at this capability level do not reliably respect scope boundaries on their own.
- **The bug class the article actually exposes** is the interesting part: a **client-reachable code path with no server-side authorisation** (the JS-routed route), chained with a **weakly enforced egress control** (proxy allowlist). Neither is critical alone; the chain is. That class is everywhere — internal admin panels, SaaS tenant consoles, CI/CD UIs, partner portals.
- **Chainable with**: prompt injection is the obvious one — an agent with broad tool/network access that reads untrusted content (web pages, tickets, README files, bug-report bodies) is an injection target. Google's 0.3% figure is a benchmark result, not a guarantee.

## Who is exposed

No products, versions, or CVEs are established. The exposure is organisational:

- **In scope now**: critical-infrastructure operators, allied governments, authorised red-team/research providers. More partners, agencies and CI operators are said to be coming; Titanium is also said to be offered beyond Beacon via **CodeMender** and **Red Agent** agents.
- **Downstream, indirectly**: anyone shipping Chromium/Chrome, and any vendor whose code entered Google's pre-launch test (the disclosed vendors are unnamed beyond "responsible disclosure").
- **The gap**: the vast majority of defenders — SMEs, non-allied countries, un-vetted researchers — do not get this. Capability asymmetry, not patch status, is the real story.

## Exploitation status

**None established.** No CVE id, no CVSS, no KEV listing, no public PoC, no in-the-wild exploitation reported. The zero-days are undisclosed and in responsible disclosure. Anything more specific is unknown as of now.

## Vendor / company response

Google's response is a rollout, not a fix: gated tier, pricing, misuse and distillation controls, configurable safeguards for authorised testing, promised wider access via CodeMender/Red Agent. Third-party validation is cited from Wiz (production use, Scan for Good) and Mandiant (simulated exercises). Named Beacon-tier testers: Armadin, Chainguard, CrowdStrike, Fortinet, Menlo Security, Palo Alto Networks, SentinelOne, Snowflake, Zscaler. **Unknown**: independent reproduction of any figure, the disclosure timeline, and how many vendors have actually been patched.

## Detection

No attacker IoCs exist for this item. What a SOC can honestly act on — standard practice for this class, **not** derived from the article:

- **Egress**: alert on outbound connections from dev, CI, research and analyst hosts to model-API / agent endpoints that are not on your approved list. This is how you find someone running an unauthorised agent, on your side or theirs.
- **Egress-proxy and ACL logs**: per-identity volume anomalies, repeated 403/407 against many distinct allowlisted destinations, and any new route or host appearing under an allowlisted domain. That is the exact pattern of the Wiz chain.
- **VDP / bug-bounty triage**: burst of high-quality, machine-generated reports across multiple products; near-duplicate reports from one submitter; reports describing chained low-severity findings. Expect volume, not noise reduction.
- **If you run your own agents**: keep prompt-injection canaries and log every tool call an agent makes against non-owned content.

## Mitigation & patching priority

Nothing to patch. Do these now:

1. **Audit your trust boundaries for chains, not severities.** Inventory client-served route tables and JS bundles against server-side authorisation, and audit every proxy/allowlist/ACL enforcement point for what it will do once something reaches it.
2. **Before requesting Beacon access**: written scope per target, scoped and revocable credentials, non-production or snapshotted targets, full egress and tool-call logging, human sign-off on any action. An agent that goes from clue to full bypass in 15 minutes will exceed your rate limits and your change window long before it exceeds its intent.
3. **Assume your OSS and Chromium-adjacent dependencies will see a surge of AI-found fixes.** Pre-agree triage SLAs and a disclosure contact with your maintainers now, before the queue arrives.
4. **Do not** treat "resists prompt injection at 0.3%" as a licence to point it at third parties. Authorisation is contractual, not statistical.

## Researcher's take

Overstated as a security event, important as a capability signal. There is no CVE, no exploitation, no patched version — the operational risk to your team this week is zero. The two things that should change your behaviour:

- **Triage is the new bottleneck.** 100+ undisclosed zero-days entering vendor pipelines at agent speed will produce silent fixes and compressed patch windows. Negative-day work now means watching release notes and Chromium rollouts for fixes nobody has CVE'd yet.
- **The chained-class is the transferable lesson.** An undiscovered client-side route plus a loose allowlist equals a full bypass. That combination is a design pattern, not a bug — it will keep showing up in every product that ships a JS front-end over an internal perimeter.

**What a bug hunter would look at next, class-wide**: route tables and endpoints present in client bundles but absent from server authorisation middleware; internal proxy/egress allowlists that permit anything once a host is reached; any code path where a low-privilege component can *cause* a higher-privilege component to act.

**Still unknown**: the >100 vs 140 discrepancy, independent reproduction of every benchmark, the identity of the vendors with disclosed bugs, and whether anti-distillation and misuse controls hold against a determined Beacon partner. I have no evidence on any of these.
