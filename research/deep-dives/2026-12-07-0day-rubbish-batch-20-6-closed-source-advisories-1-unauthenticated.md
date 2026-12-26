<!-- dive, 2026-12-07 23:36 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · 0day Rubbish batch 20 (6 closed-source advisories, 1 unauthenticated)**

**What it is**
A Full Disclosure disclosure (Dec 07 2026) of six advisories in closed-source products, each with a full root-cause analysis and a working proof of concept, published openly: 1) D-Link DAP-1350 — CVSS 9.8 unauthenticated root command execution via SQL-injection login bypass and the diagnostics field; 2) 2N Access Commander — CVSS 7.2 authenticated root via backup-storage username field; 3) Lantronix SLB — CVSS 7.2 authenticated root via CIFS/NFS passwd1 field; 4) TRENDnet TEW-827DRU — CVSS 7.2 authenticated root via tools_admin hostname field; 5) Edimax 3G-6218n — CVSS 7.2 authenticated root via TestTTCP handler; 6) Maian Responder — CVSS 7.2 authenticated upload of executable PHP executed as web user. No CVEs, no vendor advisories, no version ranges are given. Scores and affected-product claims come from the researcher, not from vendor/NVD records.

**Attack vector & preconditions**
- Item 1 (D-Link): unauthenticated remote, no user interaction — SQL injection login bypass plus diagnostics-field command injection leading to root. Chainable: login bypass → diagnostics injection; exposure depends on the device being reachable on the network.
- Items 2–6: authenticated (admin session), remote web/management-plane command injection or arbitrary PHP upload. Precondition: valid administrative credentials on the management interface. Not chainable to unauth use as described; they become serious once an admin session is reachable or hijacked.

**Who is exposed**
Closed-source network/edge hardware and management appliances: D-Link AP/access-point-class device (DAP-1350), 2N Access Commander (access control), Lantronix SLB (serial device server), TRENDnet TEW-827DRU (router/ap?), Edimax 3G-6218n (industrial/IoT AP), Maian Responder (web-based responder). Exact versions are not stated. Typical exposure: management interfaces reachable on LAN or worse on the internet; these are classic lateral-movement/perimeter targets.

**Exploitation status**
No CVE IDs, no KEV listing, no ransomware linkage, no evidence of in-the-wild use. Public PoCs and root-cause write-ups are claimed and links are provided (0day-rubbish.com/blog, github.com/Exploit-Garbage/0day-Rubbish) — treat the PoC availability as a confirmed-by-publisher claim, not independently verified.

**Vendor / company response**
None visible in the material. No patches, no advisories, no timeline. Expect none on this short notice; closed-source vendors are not obligated to ship fixes promptly. This is the batch's most important fact.

**Detection**
Only standard-class guidance is supported: watch management/HTTP interfaces for suspicious auth patterns (login-bypass attempts, repeated failed logins before successful entry), unusual POST/parameter patterns to diagnostics/upload endpoints, and web-server logs/processes for unexpected PHP/executable spawning on Maian Responder, and unexpected shell-outs/diagnostics traffic on the D-Link. No IOCs, hashes, or sensor-specific queries are provided — do not fabricate them.

**Mitigation & patching priority**
1) D-Link item first: unauthenticated root command execution is critical. Remove internet exposure of the device, restrict management to trusted VLANs, and treat any session as untrusted until patched. 2) Restrict admin-plane access for the five authenticated items; rotate credentials; monitor. 3) No patch to apply — verify vendor advisories and track the disclosure repo.

**Researcher's take**
Real but heavily unverified: CVSS 9.8 and "root command execution" per the publisher, no independent validation. Class-wide: closed-source edge/management gear is repeatedly burned by injection into diagnostics/upload/config fields and is rarely patched on short fuses. Same bug class likely lives in sibling models and firmware families from these vendors. What a hunter would check next: the same diagnostic/test/upload handlers in the same product lines, and whether sibling models share the code paths — plus internet-facing instances of these devices.
