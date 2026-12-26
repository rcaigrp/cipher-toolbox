<!-- dive, 2026-12-03 17:34 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · DoorDash breach via automated AI-powered attack (no CVE)**

**What it is**
DoorDash disclosed (Dec 3, 2026) that threat actors used automated AI tools to exploit a vulnerability and access/steal user data between Oct 22 and Nov 25, 2026. No CVE, no technical details, no vuln class, and no impact count are disclosed. Data exposed: names, emails, phone numbers, delivery addresses, drop-off locations; for a subset of delivery drivers ("Dashers"), delivery counts/assignments, first-delivery date, and certain referral bonus amounts. Not exposed: passwords, full bank account info, payment card data; for Dashers, government-issued ID numbers and driver's license info.

**Attack vector & preconditions**
Attackers exploited a "vulnerability" and used automated AI tools; vector (network/local, auth, interaction) is not disclosed. Assume network-facing exposure is the probable class (unauthenticated exploitation), but that is inference, not a confirmed fact. Chainable with phishing against exposed contact data (company warns users).

**Who is exposed**
DoorDash users (customers) and a subset of Dashers; company has not confirmed whether customers/merchants were also affected or how many users were impacted. No version or product-specific details are known.

**Exploitation status**
Single confirmed incident, no CVE, no KEV entry, no public PoC, no ransomware linkage, attacker identity/motive unknown.

**Vendor / company response**
Discovered in November; investigation launched, attacker access shut down, systems patched, users notified, law enforcement contacted, independent cybersecurity firm engaged. DoorDash plans to expand AI for vulnerability discovery/remediation. No technical advisory or CVE filed as of publication.

**Detection**
No IOCs, CVEs, or exploit signatures are disclosed — any queries below are standard for this class, not vendor-provided. Hunt for anomalous rapid/automated probing against DoorDash-style web services (bursts of requests, unusual API usage, pre-exploitation reconnaissance), anomalous data-access patterns against customer-data stores, and post-breach targeted phishing using the exposed contact data (phishing templates referencing delivery/order confirmations).

**Mitigation & patching priority**
DoorDash already patched/shut down attacker access; no external action available to users beyond watching for phishing. For security teams generally: inventory exposure of customer contact-data stores, monitor for automated probing and abnormal exfiltration, and prepare for waves of phishing using stolen names/phones/addresses.

**Researcher's take**
This is a serious data-breach event but low on technical specifics — the largest gaps are the vuln class, the exposed-record count, and customer/merchant scope, which remain unknown. The marquee lesson: AI-driven automation lowers the cost of exploitation and reconnaissance; relying on point fixes for individual vulns is not enough. Bug hunters should look next at DoorDash's API/data-exposure surfaces (order/delivery/address endpoints, Dasher data paths) and at how the company is now wiring AI for vulnerability discovery vs. how attackers use AI — the asymmetry will be the story.
