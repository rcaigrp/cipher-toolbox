<!-- dive, 2026-12-01 09:05 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Nextgen Healthcare Mirth Connect / BridgeLink <26.3.1 (ICSMA-26-335-01)**

**What it is**
CISA ICS/Medical Advisory (ICsma-26-335-01, initial release Dec 1, 2026) covering three issues against Mirth Connect, Open Integration Engine (Germany), and Innovar Healthcare BridgeLink <26.3.1, all tagged under default credentials / insufficiently protected credentials / weak password requirements. CVSS v3 9.8 (BridgeLink). Reported by Jeroen van der Ham-de Vos and Gus Verbeek. CVE-2026-128050/128061/128062 have no NVD or CVE.org record at time of writing — treat as unconfirmed/undated.

**Attack vector & preconditions**
- CVE-2026-128050: default admin password retained + API port exposed on network + RBAC extension missing or configured without limiting API privileges → attacker logs in and creates channels executing arbitrary scripts on the local machine. Network-reachable, no auth beyond default creds.
- CVE-2026-128061: keystore credentials left at default values (not randomized) — applies to Mirth Connect official Docker image (keystore creds must be explicitly set by admin).
- CVE-2026-128062: default installs enforce no minimum password length or character complexity unless set in the Install Wizard (Mirth Connect only) or mirth.properties.
- Chainable: default creds → arbitrary script execution → credential theft → server impersonation → man-in-the-middle. Blast radius: healthcare integrations moving clinical data.

**Who is exposed**
Healthcare and Public Health sector deployments (also ICS topic), worldwide; Mirth Connect, Open Integration Engine, and BridgeLink, all versions <26.3.1. BridgeLink specifically rated 9.8.

**Exploitation status**
None reported by CISA ("No known public exploitation… at this time"). No KEV listing, no public PoC, no NVD records. Early-stage; treat as pre-exploitation, not battle-tested.

**Vendor / company response**
Advisory issued 2026-12-01; remediation is the version floor 26.3.1 (patched per advisory). Track for official vendor patches and CVE records before relying on CVSS from the advisory.

**Detection**
Supported by the class, not the CVE records: monitor for API/server-port connections to Mirth Connect/BridgeLink from unexpected sources; auth logs from default/known-default admin accounts; new channel/integration definitions created outside change control; Docker image deployments with default keystore settings.

**Mitigation & patching priority**
High priority: update to ≥26.3.1 in H&HS environments; change default admin password; restrict/close the API port (firewalls, no internet exposure); install/enable RBAC limits on Mirth Connect; set explicit keystore credentials and password policy (length, complexity) in mirth.properties; isolate integrations from business networks; VPN/secure access only.

**Researcher's take**
Real impact, low public risk right now — but the failure mode (defaults + exposed port + weak passwords) is the same pattern as many ICS/medical-integration bugs, so hunt for other products with first-boot default creds and exposed APIs. Root cause is configuration discipline: a build with sane defaults on first boot would kill the class. Watch for NVD records and public PoCs and re-score once they land.
