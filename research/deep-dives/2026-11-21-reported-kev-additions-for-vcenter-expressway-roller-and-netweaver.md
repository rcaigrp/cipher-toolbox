<!-- dive, 2026-11-21 01:10 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Reported KEV additions for vCenter, Expressway, Roller, and NetWeaver**

**What it is**

The supplied article reports four CISA Known Exploited Vulnerabilities (KEV) additions. vCenter and Expressway deserve first attention where exposed because they provide privileged access to infrastructure. An internet-facing Roller instance belongs in the same emergency patch window.

**Attack vector & preconditions**

- **VMware vCenter, CVE-2026-123890 (9.8).** An alternate access path reportedly lets an unauthenticated attacker with network access bypass authentication. The article links the flaw to a campaign that also used BeyondTrust Remote Support CVE-2026-102764 (9.3), with reported backdoor deployment and data theft.
- **Cisco Expressway Series, CVE-2026-76466 (9.8).** Hard-coded credentials reportedly allow root command execution through the database service on clustered devices. The article describes an unauthenticated remote attacker with network access and persistent cookies. It gives no details on the cookie prerequisite.
- **Apache Roller, CVE-2026-129448 (9.8).** The XML-RPC endpoint reportedly deserializes untrusted vendor extension types before authentication, allowing remote code execution when the endpoint is reachable.
- **SAP NetWeaver Enterprise Portal, CVE-2025-42884 (6.5).** Unauthenticated input can reportedly influence JNDI lookups and disclose or modify server information. The article gives no evidence of code execution.

The article identifies no user-interaction requirement for any of the four.

**Who is exposed**

Inventory vCenter management servers reachable from remote support or general-purpose networks, clustered Expressway deployments with reachable database services, Roller installations with reachable XML-RPC endpoints, and NetWeaver Enterprise Portal deployments. The supplied article gives no affected version ranges or fixed build numbers.

**Exploitation status**

The article reports KEV inclusion for all four. It cites Roller maintainers acknowledging active exploitation, F6 reporting an unattributed Expressway intrusion after a public PoC appeared, and suspected China-nexus group Armory Castle in the vCenter campaign. It gives no public incident details for SAP despite the reported KEV listing. It identifies no ransomware activity or public PoCs for the other three. These claims come from the supplied article and remain independently unverified. [The Hacker News](https://thehackernews.com/2026/11/hackers-exploit-critical-vmware-cisco.html)

**Vendor / company response**

Fixes reportedly shipped in November 2025 for SAP, October 2026 for Cisco, and November 2026 for Roller and vCenter. Roller maintainers reportedly disclosed active exploitation while withholding technical and attribution details. The article provides no vendor advisory links and reports a November 23, 2026 federal remediation deadline. Verify fixed builds against vendor advisories and confirm the deadline against CISA’s catalog.

**Detection**

Preserve current and rotated logs before maintenance where feasible. Correlate across systems using timestamps, source hosts, and accounts.

- **vCenter and BeyondTrust:** Review privileged vCenter actions and correlate their sources with identity and remote-support session logs. Investigate unfamiliar source hosts, account or role changes, and unexpected administrative actions.
- **Expressway:** Look for database connections from outside the expected cluster peers, then check for unexpected privileged activity and subsequent connections to internal systems.
- **Roller and SAP:** Correlate unusual XML-RPC requests with web-service child processes or outbound connections. For SAP, review lookup errors and unexpected outbound directory or naming-service traffic where logged.

These are behavior-based hunt leads. The article supplies no campaign indicators or validated signatures.

**Mitigation & patching priority**

Patch reachable vCenter and clustered Expressway first, alongside internet-facing Roller. Expedite SAP and prioritize instances reachable from untrusted networks or handling sensitive data. Restrict vCenter management access and Expressway database access to expected sources. Disable Roller XML-RPC where operationally feasible and limit SAP outbound lookup traffic to approved destinations. If hunting finds signs of compromise, contain and investigate the affected systems alongside patching to address possible persistence.

**Researcher’s take**

The priority depends on reachability and what the service controls. A vCenter instance reachable from a remote-support network warrants urgent review even without internet exposure. For class-wide defense, review whether alternate management routes enforce the same authentication checks, whether cluster services restrict peers and use deployment-specific credentials, and whether parsers and lookup handlers can act on untrusted input before authorization. Prepare now by mapping those trust boundaries, checking log retention, and staging supported updates.
