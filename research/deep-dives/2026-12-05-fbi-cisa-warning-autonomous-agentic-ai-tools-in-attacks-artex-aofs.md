<!-- dive, 2026-12-05 10:19 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · FBI/CISA warning: autonomous/agentic AI tools in attacks (ARTEX, AOFs)**

**What it is**
A Dec. 5, 2026 FBI public service announcement warns that hackers are using autonomous AI frameworks against government, law enforcement, and critical infrastructure. CISA calls these agentic offensive frameworks (AOFs). Operators set goals; the systems plan and run steps, interpret results, and select next actions. Humans still choose targets and oversee runs. CISA names ARTEX, Cairn, PentAGI, HexStrike, and Cyber Strike AI. This is a class-of-attack warning, not a CVE advisory.

**Attack vector & preconditions**
The frameworks automate reconnaissance through data theft and can run against multiple targets in parallel. The article says they use the same tactics and target the same vulnerabilities as before, at greater speed and scale. Reported activity included cloud-tenant sign-in attempts, misuse of ConnectWise application identities, and a supply-chain compromise. The article does not specify a universal access precondition for these campaigns.

**Who is exposed**
The warning covers government, law enforcement, and critical infrastructure. CISA said it had observed and responded to numerous U.S. incidents involving federal civilian agencies, state, local, tribal, and territorial governments, and critical infrastructure, but gave no count or breakdown of attempts versus break-ins. Microsoft reported more than 2,250 cloud-tenant sign-in attempts by Storm-0940 using ARTEX in the ConnectWise compromise; some attacks reached privileged cloud access in under three hours. CrowdStrike tied an October campaign by China-based Vapor Panda to ARTEX: more than 200 organizations were targeted and malware was planted at nine. Switzerland reported five confirmed AI-agent attacks, four involving break-ins; two targeted critical-infrastructure operators, with no major disruption reported. An intrusion into European Commission systems handling staff records, medical reimbursements, and translations was detected Oct. 22.

A crawl found 8,427 publicly exposed ARTEX consoles from June 1 to Nov. 24; 7,596 first appeared after the repository was removed on Oct. 8. The article cautions that some consoles may belong to researchers or red teams.

**Exploitation status**
In-the-wild use is reported. The FBI’s Nov. 13 FLASH alert traced malicious ARTEX use to at least August; the Dec. 5 PSA broadens the focus to the wider tool class. ARTEX was open source and its repository was pulled from GitHub Oct. 8 after abuse reports. No CVE is identified, so the article provides no CVE or KEV status. The article does not describe a ransomware campaign.

**Vendor / agency response**
- FBI: Nov. 13 FLASH alert on ARTEX; Dec. 5 PSA on the broader class.
- CISA: reported numerous incidents involving AOFs but supplied no incident count or attempts-versus-break-ins breakdown.
- Microsoft: reported Storm-0940’s ARTEX use in the ConnectWise compromise and cloud access achieved in under three hours in several attacks.
- CrowdStrike: linked Vapor Panda’s October campaign to ARTEX, with more than 200 organizations targeted and malware planted at nine.
- Switzerland’s National Cyber Security Center: reported five confirmed AI-agent attacks, including four break-ins.

**Detection and mitigation**
The article’s recommendations include inventorying internet-facing assets, restricting admin interfaces, using Zero Trust access, applying least privilege and phishing-resistant MFA, reviewing service-principal sign-ins, prioritizing high-risk patches, segmenting networks, rate-limiting and alerting on high-impact APIs and bulk record access, and keeping logs in a SIEM attackers cannot tamper with. The supplied article excerpt does not provide the specific indicators listed in the draft answer.

**Researcher's take**
The reported change is speed and scale, not a new set of techniques. The available material documents activity across several sectors and countries, but does not provide an overall victim count or a complete breakdown of attempts versus successful intrusions. The article does not establish that all five named frameworks are controlled by attackers.
