<!-- dive, 2026-12-08 14:02 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Microsoft December 2026 Patch Tuesday + the still-unpatched Exchange zero-day (CVE-2026-145693)**

Scope note up front: no official NVD/CVE.org records were supplied with this item and the article prints no CVSS scores. Everything below marked *(article)* is the journalist's claim; everything marked *(unknown)* is not in the material. I am not assigning scores or versions I don't have.

## What it is

December 2026 Patch Tuesday, per the article: **1,329 Microsoft-specific CVEs**, of which 811 Windows, 220 Office, 100+ SQL Server, 78 Developer Tools; the rest (~120 by subtraction) spread across SharePoint Server, Exchange Server, Azure, Defender, .NET, 365 Apps for Enterprise, Visual Studio, PowerShell *(article; the split is my arithmetic, unverified)*.

Three things in this release matter more than the count:

1. **CVE-2026-135312 — Windows Narrator, lock-screen sign-in bypass → code execution.** Publicly disclosed pre-patch. Microsoft's wording as quoted: an unauthenticated attacker with **physical access** can use Narrator from the lock screen to bypass sign-in restrictions and run code in the context of the account used by the Windows sign-in experience; the device must offer a Microsoft-account sign-in option; no interaction from another user required.
2. **CVE-2026-20961 — Entra Connect (Entra ID Connect sync) privilege escalation**, authenticated attacker *(article)*. Mechanism, version and impact scope not stated.
3. **CVE-2026-145693 — the Exchange zero-day: still unpatched this cycle.** Article: "organizations should keep Microsoft's mitigation in place until a patch becomes available." Related, **CVE-2026-139934** (Azure API Management), patched mid-November after in-the-wild use; the article's trending list carries a SecurityWeek headline saying CISA added it to KEV.

Microsoft rated both pre-disclosed CVEs **"exploitation less likely"**.

## Attack vector & preconditions

**CVE-2026-135312 (Narrator).** Local, physical access, no auth, no user interaction. The precondition chain is narrow but real: (a) physical/console access to a powered, locked device, (b) the lock screen reachable — i.e. not hard-blocked by policy, (c) the device offers a **Microsoft-account** sign-in option. Result is code in the context of the Windows sign-in experience account — historically that context is a foothold, not the finish line: it's a pivot to local creds, cached tokens, and whatever the device itself is entitled to. Chainable with: kiosk/shared/shift-worker PCs, VDI multitenant session hosts, nurse stations, lab and factory terminals, ATM/digital-signage, help-desk remote-assist boxes — anywhere a locked screen is the only control. Not chainable remotely without an initial-access bug (RDP-console edge cases are a separate question, *(unknown here)*).

**CVE-2026-20961 (Entra Connect).** Needs an authenticated local/user foothold on the sync server, then EoP. What makes it interesting is not the EoP itself but what sits behind it: the sync server holds directory-synchronization credentials and typically runs in the **tier-0** zone with domain-joined, sometimes domain-privileged service accounts. Class-level: "on-prem agent that holds high-privilege credentials and runs as a service." Where else that pattern lives: AD FS, provisioning/enterprise-application agents, hybrid runbook workers, Azure Arc/MA agents, on-prem data gateways, management-pack servers. Same bug class, same consequence: local foothold → identity-plane compromise.

**CVE-2026-145693 (Exchange).** Mechanism, affected versions and exploit preconditions are **not in this material** *(unknown)*. What is established by the article: it is being exploited, Microsoft called that out in the December release notes, and there is **no patch** — only a mitigation you are told to keep in place. That means the exposure window is open-ended and the control is configuration, not code.

## Who is exposed

- **Narrator:** Windows desktop clients with Microsoft-account sign-in offered. Consumer-ish fleets, education, shared-device and kiosk deployments, VDI golden images that kept consumer sign-in. Domain-joined, MSA-free, kiosk-locked-down fleets are largely out.
- **Entra Connect:** every org running the sync engine on-prem (hybrid identities). One or two servers, very high value.
- **Exchange CVE-2026-145693:** on-prem Exchange. Which versions/SKUs — *(unknown from this material; do not assume Exchange Online is unaffected without checking Microsoft's own release notes)*.
- **Azure API Management CVE-2026-139934:** anyone who hasn't applied the mid-November update. The article notes Norwegian energy firms were targeted.

## Exploitation status

- **CVE-2026-145693 and CVE-2026-139934: exploited in the wild** *(article; Microsoft said so in December release notes)*.
- **CVE-2026-139934: reported added to CISA KEV** — from a headline in the article's trending list, not from the KEV catalogue itself. Verify in KEV before you action it as a mandate.
- **CVE-2026-135312 / CVE-2026-20961: Microsoft says "exploitation less likely";** both were publicly disclosed before patching, which usually means PoC interest. Whether public exploit code exists — *(unknown)*.
- The article's claim that **none** of this month's new fixes appear exploited is the reporter's assessment ("appears"), not a vendor guarantee. Treat as unverified.
- **Public PoCs, CVSS scores, ransomware linkage for any of these: not in the material.** Don't let anyone tell you otherwise from this source.

## Vendor / company response

The part worth writing down in your post-mortem process: **Microsoft highlighted exploitation of both CVE-2026-145693 and CVE-2026-139934 in the December release notes but did not update the original advisories** *(article)*. If your vulnerability process ingests per-CVE advisory pages, RSS feeds, or an advisory-scraping tool, **you will not learn that a November CVE became an in-the-wild exploitation case** until someone re-reads release notes by hand. That is a structural gap in most SOCs, and it is the single most actionable finding in this item.

Second: a zero-day going a **second** Patch Tuesday without a fix is unusual. Either Microsoft is building a fix, or the mitigation is considered durable. There's no timeline in the material. Plan for "no patch in Q1" rather than hoping.

## Detection

Everything below is **class-generic** — I have no IOCs, no log signatures and no confirmed exploit behaviour from this material. Do not treat any of it as indicator-of-compromise for these specific CVEs.

**Exchange web-app flaw (class: pre-auth endpoint abuse in a mail web app):**
- Verify the mitigation is *still applied* on every Exchange server, and re-verify after every cumulative update, hotfix rollback, or config re-run. Configuration-based mitigations live in files that updates overwrite; silent reversion is the most likely real-world failure mode here.
- Baseline and alert on: unexpected changes to Exchange front-end config files and web directories (FIM); W3SVC/HTTPERR spikes, new or unusual client-IP/UA pairs hitting mail web paths; mailbox enumeration patterns (many distinct recipient lookups from one source); unexpected mailbox access by service or application accounts.
- Post-compromise checks that are standard for mailbox-abuse classes: new/modified inbox rules, forwarding and delegate additions, unusual outbound mail volume, OAuth/app-consent grants created recently.
- Compare your estate against Microsoft's stated mitigation guidance yourself; do not assume "we followed it in November."

**Narrator / lock-screen class (accessibility-binary abuse in the sign-in experience):**
- Process-creation telemetry (4688 + Sysmon E1): a signed Microsoft accessibility binary with a **non-standard parent process**, or one that spawns a shell/script host (`cmd`, `powershell`, `rundll32`, `mshta`) — that pairing is the tell for this whole bug family, regardless of which binary is abused.
- Correlate with 4624 logon types and 4800/4801 lock/unlock: a session established from the lock screen where no expected interactive/remote-interactive logon type matches.
- Persistence hygiene for this class: alert on accessibility-related registry Run/AccessibilityFeatures-style keys and on unexpected executables staged in paths readable at the lock screen.
- **Asset-side detection is stronger than log-side here:** inventory every device where a person can physically reach a locked screen, and check via MDM/Intune baseline whether consumer Microsoft-account sign-in is offered. Remove it where it isn't needed. That kills the precondition, not the symptom.

**Entra Connect / tier-0 agent class:**
- FIM on the sync server's install/config directories and anywhere sync secrets or credentials are stored; alert on any non-admin write.
- 4624 type 3/10 logons to the sync server from unexpected sources; alert on any change to the sync service account (password rotation, group membership, SPN) outside change tickets.
- Treat the sync server as a monitored crown jewel: restricted logon rights, local admin passwords managed, no interactive admin use, all admin work via jump host with recording.

## Mitigation & patching priority

1. **Exchange CVE-2026-145693 — top priority, today.** Confirm the mitigation is present and intact on every on-prem Exchange server; record the evidence. Then hunt for the mailbox-abuse and config-change signs above. No patch exists, so this is a defence-in-depth job, not a patch job.
2. **Azure API Management CVE-2026-139934 — verify the mid-November update actually landed everywhere**, including dev/test APIM instances that get forgotten. Reported KEV-listed and exploited against energy/OT-adjacent targets.
3. **CVE-2026-20961 — high for hybrid-identity shops**, despite "exploitation less likely": patch the sync servers, then assume-tier them properly. EoP bugs on tier-0 agents punch above their CVSS.
4. **CVE-2026-135312 — priority by environment, not by score.** Standard domain-joined laptop fleet: normal cadence. Kiosks, shared/shift devices, multitenant VDI, ATMs/signage, unattended labs: treat as urgent, and strip the Microsoft-account sign-in option rather than only patching.
5. **Process fix that costs nothing:** start ingesting Patch Tuesday **release notes** (exploitation callouts), not just per-CVE advisories. Add "exploitation status changed" as a field your vuln management can alert on.

## Researcher's take

The 1,329 number is noise. Two real signals: an **unpatched, actively exploited** Exchange flaw entering its second month, and a **documentation gap** where exploitation is confirmed in release notes but not in the advisory a SOC actually reads. The second one is boring and will cost more orgs than the first.

On the two pre-disclosed CVEs, I'd push back gently on the "exploitation less likely" framing. Narrator-class flaws have a long history of being the *second* step in physical-access and shared-device attacks, and they are cheap to find because the pre-auth local surface is large and inconsistent across Windows SKUs. The bug class to keep variant-hunting is **"rich functionality reachable from the sign-in/lock screen that inherits the sign-in experience's context"** — every accessibility, recovery, assist, setup and diagnostic entry point in that surface is a candidate, and Microsoft's own precondition wording ("must offer a Microsoft-account sign-in option") tells you the auth boundary differs by configuration. Configuration-dependent auth boundaries are where these bugs live.

For Entra Connect, the more useful question isn't "is this CVE bad" but "what is the blast radius of a local foothold on any tier-0 agent we operate." If the answer for your estate is "domain and cloud identity," the EoP CVE is a symptom of a tiering problem you already have.

For the Exchange flaw: mechanism isn't in the material, so I won't guess at it. What a bug hunter does with an unpatched, exploited pre-auth mail flaw is map the **pre-auth request surface of the Exchange web apps** and look for endpoints that act on mail data without a caller-identity/permission check — the confused-deputy / missing-authz class — across every front-end endpoint, not just the one that got found. That's a variant-analysis exercise, not a claim about this CVE.

Adjacent, from the article's sidebar only (unverified headlines, worth a separate look): Microsoft Agent Framework releases reportedly poisoned with a credential stealer, HashiCorp restricting releases after a cyberattack, SAP source code reportedly compromised. That's a supply-chain wave hitting developer tooling and AI-agent frameworks simultaneously — if you consume agent-framework or CI/CD packages, that's the thread to pull next.

**What to prepare now:** (1) evidence that the Exchange mitigation is intact fleet-wide, re-checked after every update; (2) release-notes ingestion into vuln management with an exploitation-status field; (3) an inventory of physically reachable and shared Windows devices with their MSA sign-in posture; (4) a tier-0 review of every hybrid-identity agent you run.
