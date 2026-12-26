<!-- dive, 2026-11-23 23:41 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Q3 2026 ransomware and data extortion**

**What it is.** Help Net Security, citing Check Point Research, reports a record 2,830 victim listings across 117 ransomware brands in Q3, up from 91 active brands in Q2. The top ten accounted for 49% of listings, down from 71% in Q1. Qilin and The Gentlemen together accounted for about a quarter. Listings measure public claims. DeadLock’s July batch apparently included older cases, and a first observed claim does not establish when a group formed. Chainalysis estimates 28% paid in 2025, while Coveware reports fewer than one in four incidents now results in payment. These figures cover different reporting windows and do not establish a Q3 payment rate.

**Attack vector & preconditions.** The Stadler Rail case illustrates third-party access risk. Attackers reportedly obtained technical information through a compromised supplier-connected platform. The article leaves the initial access method, network or local entry, authentication, user interaction, and subsequent access chain unknown. Data theft alone can support extortion, as illustrated by the reported publication of stolen data after Berlin refused to pay.

**Who is exposed.** Business services accounted for 34% of claims, with industrial manufacturing and consumer goods and services at 13% each. The US accounted for 42%. These are shares of listings. The report identifies no affected product or version. Review supplier-connected platforms and externally managed access, especially where partners can reach sensitive files.

**Exploitation status.** The article describes real-world ransomware and data-extortion incidents. It identifies no underlying vulnerability, CVE, public PoC, or CISA KEV entry. The reported ShinyHunters breach of Cl0p’s leak site has disputed attribution.

**Vendor / company response.** Stadler Rail and Berlin publicly refused payment. Rhysida subsequently published about 5.8 TB of stolen data, according to the article. Fairlife disclosed an attack and its data later appeared online, but payment status remains unknown. The article gives no product patch or technical remediation timeline.

**Detection.** Correlate identity, partner-platform, file-access, and egress logs. Hunt for partner or service-account logins from unfamiliar devices or networks followed by unusually broad reads, bulk exports, or outbound transfers to new destinations. Use account and time-window correlation to prioritize review. The article supplies no technical indicators.

**Mitigation & patching priority.** Inventory third-party access, scope each integration to the data it needs, enforce MFA for interactive partner access, and test rapid session and token revocation. Prioritize patching exposed services with known exploited flaws using the organization’s normal vulnerability process. Exercise a data-theft response alongside backup restoration so the team can contain exposure and assess notification obligations even when systems stay online.

**Researcher’s take.** The wider spread of claims makes gang-specific watchlists less useful as a primary defense. Review the shared trust boundary across supplier portals, federated access, and service accounts. Prepare now by checking whether a single partner identity can read or bulk-export data beyond its business scope, and whether that activity would alert the SOC.
