<!-- dive, 2026-12-02 13:14 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · ZDI-CAN-38138 (VMware, upcoming ZDI advisory)**

**What it is**
A not-yet-publicly-disclosed vulnerability in VMware, discovered by Nicholas Zubrisky (TrendAI ZDI) and reported to the vendor 2026-12-02. It is on the ZDI upcoming list, meaning no CVE, no patch, no advisory yet; the vendor has until 2027-04-01 to ship a fix or workaround. Severity as listed: CVSS 7.0 (AV:L/AC:H/PR:N/UI:R/S:U/C:H/I:H/A:H). That's local, high complexity, no privileges needed, user interaction required, with confidentiality/integrity/availability impact. The same researcher also reported ZDI-CAN-38156 (VMware, CVSS 7.0) and ZDI-CAN-37904 (VMware, CVSS 4.4) — the cluster of Zubrisky-reported VMware items suggests a focused research effort against VMware products. No CVE id, product name, version or root cause is in the material; anything beyond the vector/score and the upcoming-list status is unknown, not inferred.

**Attack vector & preconditions**
Local access required (AV:L), high attack complexity (AC:H), no privileges (PR:N), user interaction (UI:R). Realistically: an attacker needs local presence (or a foothold) in a VMware-related environment and a user to act (open a file, click, etc.) before the impact lands. No network-only path and no privilege escalation requirement are indicated. Chainable as the local/low-friction foothold in a chain (e.g., after an initial foothold or in an interactive management workflow), but nothing in the material establishes a specific chain — treat that as hypothesis, not fact.

**Who is exposed**
VMware products. No specific product/version is stated in the material. Typical exposure: host/hypervisor management planes, workstation/desktop installs, and anywhere VMware tooling/services run; admin-console and workstation surfaces are where UI-required local bugs typically land, but this is inference, not a record. 668 upcoming ZDI advisories are pending (many VMware and Linux), so the broader VMware attack surface is being actively mined right now.

**Exploitation status**
Not publicly exploitable — no public PoC, no in-the-wild reports, no KEV entry, no CVE. It is a pre-disclosure report: the vendor has not shipped a fix yet. ZDI customers get protected via security filters ahead of public disclosure; that protection does not extend to non-customers. Nothing is known about exploitation attempts.

**Vendor / company response**
Reported 2026-12-02; vendor has until 2027-04-01 (about 4 months). ZDI coordinates a public advisory once a patch exists. No patch or advisory exists today. Do not treat the ZDI list entry as an advisory — details will change at disclosure.

**Detection**
No indicators, logs, or queries are provided for this specific bug; fabricating them would be wrong. Standard-class detection for local UI-required VMware-adjacent bugs: monitor for anomalous local processes/scripts on VMware管理 workstations and servers, unexpected modification of VMware config/services, and user-interaction patterns around VMware management tools (processes spawning from unexpected parent chains). These are class-level heuristics, not confirmed detections for this CVE.

**Mitigation & patching priority**
No patch to apply today. Priority is containment: restrict local access to VMware management environments, harden workstation/admin endpoints, keep VMware components on supported versions, watch for the public advisory (up to 2027-04-01), and validate any vendor workaround once issued. Treat as "prepare, don't patch" until a fix lands.

**Researcher's take**
7.0 with AC:H + UI:R is moderate, not a critical remote kill — but the timing (Zubrisky double-report on VMware, 2027-04-01 deadline) means the class is likely real and actively being hunted. The bug-hunting next step is reviewing Zubrisky's other upcoming VMware items and the same product surface for shared patterns (command parsing, config handling, user-supplied content in management/desktop components), plus a broad pass of the ZDI upcoming list for local UI-required VMware bugs. Don't wait for 2027-04-01: reduce local exposure and confirm an incident-response runbook for the eventual advisory.
