<!-- dive, 2026-12-02 21:16 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Sophos 2026 Enterprise Ransomware Report**

**What it is** — Not a vulnerability; an industry-wide threat-landscape finding. Sophos's The State of Ransomware in Enterprise 2026 reports: enterprise median ransom demand nearly doubled to $2M (median payment $1.54M, highest in three years), encryption rose after two years of decline, more incidents combine encryption + data theft, and MFA is widespread but not a reliable blocker.

**Attack vector & preconditions** — Most common initial access: compromised credentials; also malicious email/phishing and exploited vulnerabilities. Entry points split by vector: exposed apps/systems (credentials/exploitation), user devices and firewalls (others). No auth needed to launch the attack class itself — the precondition is identity/app exposure. Chainable by definition: initial access → lateral movement → deployment → encryption + extortion; MFA enabled on nearly all credential-compromised incidents, and ~2/3 of those still got encrypted.

**Who is exposed** — Enterprises broadly; mid-sized organizations saw both demand and payment fall, but enterprise-scale orgs bear the brunt (highest share of encryption+theft incidents, longest recovery, highest losses). Typical deployment: hybrid cloud/internet-facing apps, user devices, firewalls.

**Exploitation status** — Industry telemetry, not a single CVE; no KEV/PoC. Data comes from enterprise incident reporting, not attacker telemetry, so counts are self-reported.

**Vendor/company response** — None applicable; it's a market-survey finding, not a vendor advisory. Sophos is the research source.

**Detection** — Firewalls caught most attacks before deployment; ~half of those incidents still ended in encryption. Logs worth checking: firewall/edge device blocks vs. deploy events, identity logs for anomalous credential use, backup-restore logs, ransomware deploy/encryption stages. No vendor-specific IOCs in the material.

**Mitigation & patching priority** — High. Credential hygiene (rotate, MFA everywhere — but don't rely on MFA alone), exposed-app inventory/patching, immutable/segmented backups (two-thirds of encrypted-data orgs used them and fewer still paid), and assume detected-at-firewall ≠ stopped. Ransom payment is a recovery path for only ~half; treat extortion as a data-loss event, not just an incident.

**Researcher's take** — The headline is not just higher demands; it's that the controls that matter most (MFA, firewall) are now hygiene, not a shield. The sharpest signal: encryption + theft combined is rising, so backup and cleanroom recovery planning matter more than payment negotiation. For a bug hunter, variant analysis points at exposed apps and weak identity processes as the bottleneck — the weak link is the attacker's entry, not the ransomware.
