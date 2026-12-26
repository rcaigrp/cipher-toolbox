<!-- dive, 2026-12-02 13:10 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · ZDI-CAN-38156 (VMware, upcoming ZDI)**

**What it is**
A local, unauthenticated, user-interaction-required vulnerability in VMware, reported to the vendor 2026-12-02 and not yet patched. Reported by Nicholas Zubrisky (@NZubrisky) of TrendAI Zero Day Initiative; vendor deadline to publish a fix/workaround is 2027-04-01. Published severity: CVSS 7.0, AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H. No CVE id is assigned yet (it is an upcoming-advisory listing), so there is no NVD record, no public PoC, and no confirmed exploit status. Do not treat the score as a consensus measurement of a confirmed exploit in the wild — it is the ZDI's score for an unreleased finding.

**Attack vector & preconditions**
Local attack vector (AV:L), high attack complexity (AC:H), no privileges required (PR:N), user interaction required (UI:R), scope unchanged (S:U), with high impact to confidentiality, integrity and availability (C:H/I:H/A:H). In practical terms: something must already be able to reach the vulnerable surface on a VMware host or component — typically an attacker with local/adjacent access plus some way to coax a user or process into doing the triggering action. High complexity means it is not a one-click remote takeover; chaining is plausible (e.g., initial local access → use as a jump/escalation step), but nothing in the material establishes a specific chain, a specific CVE, or a specific affected file/function.

**Who is exposed**
VMware products/deployments per the ZDI advisory — the material does not name the specific product, version, or component. Typical VMware-heavy estates: hypervisors, management consoles, player/desktop tooling, and any appliance or workstation running affected VMware software. Because the score is AV:L with UI:R and AC:H, the realistic exposure is co-located/workstation-class or host-adjacent access, not internet-facing alone. No versions are given.

**Exploitation status**
Unknown / not yet exploited as far as this material shows. It is on the ZDI upcoming list only — no in-the-wild activity, no public PoC, no KEV entry, no ransomware linkage, no confirmed exploitation. A related trend-line: VMware appears repeatedly in the upcoming list (e.g., ZDI-CAN-33551 CVSS 8.2, ZDI-CAN-36536 and ZDI-CAN-36532 CVSS 9.6, ZDI-CAN-34721 CVSS 8.8, ZDI-CAN-38138 CVSS 7.0). That pattern is worth watching but is not evidence of active attacks.

**Vendor / company response**
No fix, advisory, or technical detail yet. ZDI relationship is pre-disclosure: vendor has been contacted 2026-12-02 and given until 2027-04-01 to publish a fix or workaround. Do not expect a patch before that window. No CVE, no advisory link, no patch status exists in the material.

**Detection**
No CVE-specific indicators exist yet. Standard practice for this class (local, UI:R, privilege-adjacent, VMware-adjacent):
- Alert on unexpected local processes/services touching VMware components or management interfaces, and on interactively triggered anomalous actions in VMware-related sessions.
- Flag unusual outbound connections from VMware host tooling/processes; review local-session telemetry for anomalies.
- Tighten and monitor UI/interaction patterns on shared or administrative VMware boxes.
Treat any signature as provisional, not a confirmed detection — no unique indicator for this vuln exists yet.

**Mitigation & patching priority**
Not an emergency-patch candidate yet — there is no public disclosure, no confirmed exploitation, and no fixed version. Priority: medium. Watch for ZDI/vendor advisories; when a CVE and patch land, patch VMware-hosted systems promptly. Until then: reduce local/interactive access to VMware systems, keep interfaces out of untrusted networks, and monitor for unusual host/session behavior.

**Researcher's take**
The 7.0 score should not be read as a panic-level remote worm; it reflects local, constrained attack conditions with high complexity and UI. The real signal is the VMware cluster of upcoming advisories from ZDI. A bug hunter would look next at: the same VMware codebase for parser/handler bugs of a local, privilege-bypass flavor (UI-triggered, high-impact, low-auth), cross-checking the gap between "reported" and "patched" in release notes, and watching whether Zubrisky's cluster of 7.0-class VMware findings turns into a chain. Negative-day discipline: monitor ZDI upcoming list and vendor channels from now; prepare VMware-host hardening and local-session monitoring rather than chasing a fix that does not exist yet.
