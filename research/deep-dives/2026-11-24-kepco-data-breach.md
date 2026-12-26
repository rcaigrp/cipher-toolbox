<!-- dive, 2026-11-24 04:09 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · KEPCO data breach**

**What it is**

Korea Electric Power Corporation disclosed a breach affecting approximately 1.5 million people across KEPCO ON, its customer portal, and its supplier relationship management (SRM) platform. KEPCO ON exposed data for 650,487 people, including government or other unique ID numbers, contact details, and card, bank account, and billing information. SRM exposed data for 869,761 people across two groups, including unique IDs in one group and employee IDs and contact details in the other. The article gives per-platform counts and does not establish whether the groups overlap across platforms. [SecurityWeek](https://www.securityweek.com/1-5-million-impacted-by-data-breach-at-south-korean-electric-company-kepco/)

**Attack vector & preconditions**

KEPCO attributed the breach to an external attacker. Initial access, network versus local access, authentication requirements, user interaction, and any chaining between the two platforms remain unknown. KEPCO mentioned AI-assisted attacks as a broader concern. AI use in this incident is unconfirmed.

**Who is exposed**

The disclosed scope covers electricity customers, SRM users, KEPCO staff, and partner employees. The article identifies two KEPCO services and gives no affected software versions or evidence of exposure at other operators.

**Exploitation status**

KEPCO confirmed exfiltration on November 20. A forum user called Noiem reportedly claimed on November 19 to have stolen customer and supplier data, bidding documents, and contracts. South Korea’s Personal Information Protection Commission (PIPC) said KEPCO verified sample data and confirmed a dark-web posting. PIPC has not attributed the intrusion to Noiem, and the document theft claim remains unverified. The article identifies no CVE, public proof of concept, KEV listing, or ransomware involvement.

**Vendor / company response**

KEPCO said it suspended both services upon discovery, blocked external access, reviewed the systems, and took remediation actions. It notified affected people and authorities and said it would share details of financial-data exposure with government and financial institutions. PIPC opened an investigation. The article provides no patch details or service restoration date.

**Detection**

Start with identity, application, database audit, and egress logs for both platforms. Work backward from November 20, the date of confirmation. Group sensitive reads and exports by account, session, and application. Compare record counts and bytes returned against normal activity for each role, then correlate outliers with role changes, new source networks, and outbound transfers. These are generic exfiltration hunts. The report provides no technical indicators tied to the intrusion.

**Mitigation & patching priority**

High priority for teams operating customer or supplier portals that hold comparable data. Restrict bulk export permissions, reduce routine access to full payment and ID fields, and alert on unusual access by both users and service accounts. The disclosed information does not identify a patch to prioritize.

**Researcher’s take**

The confirmed harm is exposure of sensitive personal and financial data. Customer billing details could support convincing utility impersonation, and supplier and employee details could support vendor payment fraud. The root-cause bug class remains unknown. For similar portals, defensively review record-level authorization, export controls, and shared identity and service-account privileges across customer and procurement systems. Prepare bulk-read alerts and rehearse independent callback verification for payment-detail changes now.
