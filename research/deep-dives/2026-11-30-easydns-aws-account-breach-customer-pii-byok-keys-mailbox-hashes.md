<!-- dive, 2026-11-30 01:00 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · easyDNS AWS-account breach — customer PII, BYOK keys, mailbox hashes**

**What it is**
A breach of Canadian registrar/DNS provider easyDNS (founded 1998; easyDNS DNS, easyMail, easyWeb). Attackers breached the company's AWS account — detected morning of Thursday Nov 26 — stealing BYOK (Bring Your Own Key) keys, customer personal data, and password/SMTP hash material. No CVE; no CVSS.

**Attack vector & preconditions**
Per easyDNS, initial access came Wednesday Nov 25 morning via an internal monitoring/management system that allowed attacker to run commands on multiple servers; that system has been taken offline and the path sealed. In a later stage the attacker copied customer database tables and read AWS API keys. No public exploit code; conditions unknown — internal monitoring system with over-broad management privileges is the precondition. Chainable: stolen AWS keys + database tables → lateral movement into customers' BYOK-backed Route53 (easyRoute53) and data-in-transit exposure.

**Who is exposed**
~100,000 active users notified (Friday). Exposed data varies by customer: names, emails, physical addresses, phone/fax numbers, limited billing data (last-4 card digits, expiry month/year, postal code, billing name/address/phone); SHA256-hashed, unsalted passwords for 28,941 easyMail mailboxes across 14,780 domains; a legacy file of 6,413 outbound SMTP passwords for inactive accounts. ~550 customers / ~600 BYOK keys plus 150 sub-account keys notified separately. Not reported stolen: full credit card numbers, easyDNS account passwords, REST API keys.

**Exploitation status**
No CVE record. Not in CISA KEV. No public PoC. Breach is reported by the vendor, not independently confirmed by external sources — treat scope/details as company-reported. Unsalted SHA256 hashes are trivially crackable — high risk for affected customers.

**Vendor / company response**
CEO Mark Jeftovic confirmed Friday; ~100k users notified Friday, ~550 customers/600 keys notified the morning of the 26th. easyDNS is forcing password resets on next control-panel login and told customers to rotate control-panel-stored AWS keys immediately; easyMail users advised to change passwords. Remediation path: internal monitoring system offline and sealed. Timeline (Nov 25 initial access → Nov 26 detection/containment → Nov 27 notice) is company-stated and unverified externally.

**Detection**
No CVE/IoC data. Standard for this class: watch AWS account for unauthorized key use (CloudTrail, access-key auth anomalies, new/changed keys, unusual API calls), internal monitoring/management plane access, outbound copies of customer DB tables, and new logins to control panel. For customers: monitor own AWS accounts for unexpected key usage (CloudTrail, key-rotation audit), watch for phishing/BEC impersonating easyDNS.

**Mitigation & patching priority**
High/critical for customers. Rotate all AWS keys stored in easyDNS control panel immediately; change easyMail passwords (especially if hashes crack); reset control-panel passwords on next login; review billing-data exposures and consider card reissue if last-4/expiry/postal-code patterns match fraud targets. EasyDNS: confirm credential rotation, review/disable the monitoring path, verify no persistence. No vendor patch to install — action is rotation and hygiene.

**Researcher's take**
Bad news but contained-ish: no full card numbers, no account passwords, no REST API keys reported. The unsalted SHA256 easyMail hashes and SMTP legacy file are the real damage — expect offline cracking in the days after disclosure. The systemic flaw is an over-privileged internal monitoring system with management-plane access plus improperly salted hashes — a class-wide issue (any legacy SMTP password store, any unsalted hash, any internal admin tool with lateral reach). Bug hunters: look for adjacent flaws — other internal management systems with command execution, over-broad AWS IAM (including sub-account keys), unsalted/legacy password stores, and whether BYOK key material remains valid after rotation.
