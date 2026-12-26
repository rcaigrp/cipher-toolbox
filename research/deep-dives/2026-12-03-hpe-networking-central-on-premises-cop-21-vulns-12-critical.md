<!-- dive, 2026-12-03 03:20 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · HPE Networking Central On-Premises (COP) — 21 vulns, 12 critical**

**What it is.** HPE Networking patches 21 vulnerabilities in the Central On-Premises (COP) management platform, including 12 critical-severity bugs. The two highest are CVE-2026-137285 and CVE-2026-137286 (CVSS 10.0): two hardcoded-credentials flaws allowing remote, unauthenticated SSH login to gain full administrative access or obtain/modify sensitive information. CVE-2026-137287 (9.9) is privilege escalation from low-privileged remote attacker; CVE-2026-137288 (9.9) is command injection leading to unauthorized access to internal services; CVE-2026-137289 (9.8) is insecure deserialization in a COP API endpoint bypassing authentication; CVE-2026-137290 (9.6) is SSRF; CVE-2026-137291 (9.3) is an authentication bypass; plus CVE-2026-137292/293 (9.3, CSRF/auth bypass), CVE-2026-137294 (9.1, hardcoded credentials), CVE-2026-137295 (9.1, auth bypass), CVE-2026-137296 (9.0, auth bypass); eight high-severity and one medium (path traversal) flaws also fixed.

**Attack vector & preconditions.** Network-facing services (SSH, web/API, CLI) are the attack surface. Most critical flaws need no authentication and no user interaction; some require low-privileged remote access. Chainable: auth-bypass/hardcoded-credential findings can cascade into admin access, internal-service access and sensitive-data modification; SSRF/deserialization can pivot into adjacent hosts. No exploit code or PoC details are in the material.

**Who is exposed.** HPE Networking COP deployments below version 2.5.8.13. Typical deployments manage networking infrastructure, so unauthenticated admin access would be high-value and reachable wherever the management interfaces are exposed beyond a trusted segment.

**Exploitation status.** Unconfirmed. HPE says it discovered the bugs internally and is not aware of exploitation; HPE Networking urges patching anyway. No KEV listing, public PoC or in-the-wild evidence is given in the material. Treat as high-confidence but unobserved exploitation — old hardcoded-credential bugs tend to be trivial to weaponize once published.

**Vendor response.** HPE Networking issued patches; COP version 2.5.8.13 and above contain fixes for all 21 defects. HPE recommends restricting CLI / web management interfaces to a dedicated L2 segment/VLAN and/or L3+ firewall policies, plus accounting/logging for tracking and user activity.

**Detection.** Not specified in the material; standard class-of-bug checks: SSH logins from unexpected/external sources to COP management hosts, web/API access to unusual endpoints, authentication-failure and deserialization/command-injection error patterns, and audit logs for administrative activity. No specific signatures are provided.

**Mitigation & priority.** Patch to ≥2.5.8.13 immediately — treat as top priority given 10.0/9.x scores and unauthenticated/trivial attack paths. Until patched: restrict interfaces to a dedicated VLAN/segment with firewall rules, enforce SSO/logging, and disable unused interfaces.

**Researcher's take.** This is a class-wide event, not a one-off CVE: hardcoded credentials + auth bypass + deserialization + SSRF across one management stack. The same flaw pattern likely exists in other HPE/vendor management planes; review all management interfaces and creds. A bug hunter should look at every unauthenticated API endpoint and every hardcoded credential/default-password path in COP.
