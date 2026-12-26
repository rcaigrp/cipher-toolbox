<!-- dive, 2026-11-25 05:50 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Guadeloupe hospital ransomware investigation**

**What it is** · A cyber incident at the University Hospital of Guadeloupe disrupted clinical care. The report describes database encryption and computer and telephone outages. The hospital suspended radiotherapy over safety concerns, canceled Monday chemotherapy sessions and postponed some surgeries. Staff fell back to paper prescriptions and manual lab-result collection. Emergency care, dialysis and urgent cardiac procedures remained available.

**Attack vector & preconditions** · France’s cybersecurity agency, ANSSI, is investigating whether access came through an unnamed IT supplier reportedly compromised months earlier. The entry point, network reachability, authentication requirements, user interaction and path to the databases remain unknown.

**Who is exposed** · The reported impact is at the University Hospital of Guadeloupe. No affected product, version or CVE was identified. For a defensive review, prioritize supplier-managed access that can reach clinical systems, database administration or backups.

**Exploitation status** · ANSSI suspects ransomware in a real-world incident. The operator and any data theft remain unconfirmed. Hospital management said Monday it had received no ransom demand and ruled out paying. No public PoC or KEV entry is identified in the material. A link to the separate incidents at Bordeaux University Hospital and France’s National Cancer Institute remains unestablished.

**Vendor / company response** · Outages reportedly began Saturday evening. As of Tuesday, clinicians still lacked access to electronic records. The hospital planned to check systems for malware before restoring them in stages and warned patients about impersonation attempts. Prosecutors opened a criminal investigation. No supplier advisory, patch or date for full recovery was reported.

**Detection** · Start with the Saturday outage window and work backward across VPN, identity, remote-support, endpoint, database and backup logs. Correlate unusual supplier-account sessions with new privileged logons or remote administration on clinical servers. Look for abrupt bulk file changes, database-service interruptions and backup deletion or retention changes. These are hunt hypotheses. The report provides no incident-specific indicators.

**Mitigation & patching priority** · Give clinical continuity and safe recovery immediate priority. Preserve logs, review active supplier sessions and restrict suspect access in coordination with clinical operations. Validate isolated backups and test restored clinical workflows before reconnecting systems. No incident-specific patch is identified.

**Researcher’s take** · The patient-care disruption makes this a critical operational incident even while attribution and data theft remain unresolved. The supplier-access hypothesis warrants reviewing whether vendor identities can cross into clinical administration or backup management, and whether those paths are logged and can be revoked independently. Prepare now by rehearsing supplier-access revocation alongside paper workflows for oncology orders, prescriptions and lab results, including reconciliation when systems return.
