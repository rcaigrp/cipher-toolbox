<!-- dive, 2026-12-16 01:13 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Askeal Starter — AI + curated OSINT knowledge platform (product launch, no CVE)**

**Status of the item.** This is a vendor announcement, not a vulnerability or a threat report. Help Net Security published it as "Industry News" on 16 Dec 2026. The material contains no CVE, no CVSS, no affected version and no incident. Everything below labelled *analysis* is my reasoning about this class of tool, not a claim from the article.

## What it is

Per the article: Askeal is a platform that combines AI with (a) a community of contributing security researchers/practitioners and (b) curated OSINT. It exits beta after nine months, claims 1,000+ pieces of user feedback, and launches a "Starter" plan for extended access. Claims made: 400+ contributors from 50+ countries in five months; cross-referencing of "multiple vetted sources"; users can verify the information behind an answer; hosted in Europe; and a guarantee that neither contributor nor user data is used for AI model training. Named contributors include Steven Lim (KQLWizard, detection rules / hunting queries), Christopher Ijams (ex-NSA), "Microsoft engineers", and vendors SmishAlert, AI SPERA and Pradeo. Quote from CEO Roxane Suau.

## Attack vector & preconditions

None. There is no flaw described, no exploit path, no preconditions to discuss. For the record, what the article does *not* say: no underlying model or LLM provider, no pricing, no tenant model, no certifications (SOC 2 / ISO 27001 not mentioned), no bug bounty or security whitepaper, no public list of the "vetted sources". I am not going to guess at these.

## Who is exposed

No product or version is exposed. The relevant population is teams that would adopt it: SOC/IR analysts, detection engineers, vuln-management staff — i.e. exactly the people who handle case data, internal hostnames, and draft detections. Adoption risk here is data-handling and trust risk, not exploitability.

## Exploitation status

Not applicable. No in-the-wild activity, no public PoC, no KEV entry, no ransomware link — and nothing in the material suggests otherwise.

## Vendor / company response

No incident, so no patch or advisory. What Askeal states in the announcement is the two things a buyer should actually verify in writing: EU hosting, and a no-training guarantee covering both contributor and user data. Note the announcement does not state whether it is paid/syndicated content; treat the contributor counts and "vetted" framing as marketing until you have seen it independently.

## Detection

Nothing to detect — no IOCs, no logs, no queries are supported by the material. The only SOC-relevant activity is normal SaaS onboarding hygiene if your team adopts it: log egress to the platform, and treat pasted content as potentially containing third-party data.

## Mitigation & patching priority

No patch. Priority is **pre-adoption governance**, and it is low urgency:

- Before any real case data goes in, confirm in the contract/DPA: no-training wording, subprocessors, retention, data residency, deletion path.
- Decide an input policy up front — what may be pasted (no customer identifiers, no internal topology, no unreleased vuln detail).
- Treat community-contributed detection content as **untrusted input to your SIEM**: read and test every rule/query before it reaches production. Attributed authorship (a named MVP, an ex-NSA engineer) is provenance, not validation.
- Keep a verification habit the product itself recommends: check the cited source before acting on an answer.

## Researcher's take

As a threat: zero. As a signal: mildly interesting. The interesting part is not the launch, it is the model — paid contributor community plus AI plus curated OSINT — because it puts human-authored security content directly into an AI retrieval path. That is the class where the failure modes are trust and provenance, not code execution: plausible-but-wrong guidance, stale content presented as current, and whoever can get content into the corpus shaping what thousands of analysts are told. I would want to know, as a buyer: who can contribute, how contributions are reviewed, whether the "vetted sources" list is public, and whether answers are reproducible back to a primary source.

What I would look at next in this product class, defensively (no testing, no scanning — this is a design review list): tenant isolation and whether one user's queries/retrievals can surface another's; whether contributor-supplied content is treated as data or can influence behaviour; scope of retrieval per query; and whether the no-training claim is enforced technically or only contractually. Those are the checks that generalise across every AI-assisted security research tool you are likely to be asked to evaluate in the next year.

Ranking: **info**. No action this week unless someone on the team wants to trial it, in which case do the four bullets above first.
