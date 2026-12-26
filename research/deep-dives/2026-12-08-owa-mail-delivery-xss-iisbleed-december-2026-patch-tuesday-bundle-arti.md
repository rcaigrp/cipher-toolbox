<!-- dive, 2026-12-08 18:51 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · OWA mail‑delivery XSS ("iisbleed"/December 2026 Patch Tuesday bundle) — article ID CVE‑2026‑145693, unverified**

**Provenance first (read this before acting).** The tooling supplied **no official NVD/CVE.org record** for this item. Every CVE ID, CVSS score, version claim and "actively exploited" statement below comes from the Krebs post and the third parties it quotes (Rapid7, Ivanti, Tenable, SANS ISC). I have not verified any of them against a CVE record, MSRC/December bulletin, or the CISA KEV catalog. Treat the IDs as *plausible but single‑source*, not confirmed. I am not calling them wrong — I'm saying I can't vouch for them.

---

### What it is
Per Krebs: Microsoft disclosed on **Sunday 2026‑12‑06** that attackers are exploiting a **cross‑site scripting bug in Outlook Web Access** (article ID `CVE-2026-145693`). Adam Barnett (Rapid7), quoted in the piece, describes the flow as attacker‑supplied mail carrying a script that executes when the recipient views it in OWA, letting the attacker **read or send mail as the victim**. Chris Goettl (Ivanti) says Microsoft **re‑enabled the temporary mitigation used for the July Exchange zero‑day** (`CVE-2026-42897`, also unverified here) and has given **no date for a permanent fix**.

The rest of the December release, as reported: **≥1,326 vulnerabilities, 105 "critical," second‑largest Patch Tuesday ever**; `CVE-2026-139934` = Azure API Management, **9.8 CVSS, actively exploited, fix available, attackers used it to steal API credentials** (rotation required); `CVE-2026-145705` = "iisbleed," an IIS secret‑disclosure patch that makes it easy to pull `web.config`.

### Attack vector & preconditions
- **Delivery:** network, no auth to *send*. Attacker emails a payload to an address hosted on the victim Exchange server.
- **Trigger:** user interaction — the recipient opens the message in OWA. This is a **rendered‑content XSS**, not remote code execution.
- **Impact ceiling:** script runs in the victim's authenticated OWA origin → read mail, send mail as the victim. Anything beyond that (rules, forwarding, delegation, OAuth grants, session token theft) is **plausible but not stated in the material** — treat as an assumption to test, not a fact.
- **Chainability (my analysis, not sourced):** a mailbox‑write primitive chains into phishing from a trusted internal sender, and into persistence via inbox rules/forwarding. That's the standard XSS→mailbox‑takeover pattern for this class.

### Who is exposed
The article states, via Goettl, that **Exchange Server 2016 and 2019 will get no fix** and that Microsoft's advice is to "consider them permanently vulnerable" against this flaw. **Flagging that as the single most important line to verify against the actual Microsoft advisory** — it runs against normal Exchange servicing expectations and may be a wording error or a reference to specific build/SE tracks. Affected versions, patch availability for SE, and the KB numbers are **not in the supplied material**.

### Exploitation status
- Reported in‑the‑wild exploitation of the OWA flaw: **claimed by Krebs + Ivanti, unverified** by any record supplied.
- Exploitation of `CVE-2026-139934` (APIM): **claimed**, unverified.
- **Public PoC:** unknown. **KEV listing:** unknown — check the catalog directly. **Ransomware linkage:** unknown; no evidence either way in the material.
- The article's own text is **truncated** mid‑sentence ("the OWACalendar. …"). I won't guess what followed.

### Vendor / company response
Microsoft: fixes shipped for the Patch Tuesday set; temporary mitigation re‑enabled for the OWA bug with **no permanent fix date announced** (per Ivanti). Notably, **the article contains no Microsoft advisory link, KB, or MSRC statement** — the vendor's own words are second‑hand. Goettl also flags the mitigation's **known side effects**: calendar printing from OWA breaks, inline images may not display, published calendars can return HTTP 500.

### Detection (generic class guidance — NOT from any supplied advisory; no vendor IOCs exist in this material)
There is no reliable log signature for the malicious script itself: mail body content isn't in IIS or transport logs. What a SOC can actually run:
- **Content search, not log search:** transport/message‑tracking or mailbox content search for `<script`, `onerror=`, `onload=`, `javascript:` in mail bodies across the last 30–60 days. Requires content indexing; expensive but this is the only real signal.
- **Post‑complication signals on OWA‑authenticating accounts** (standard for mailbox takeover): new inbox rules — especially move‑to‑deleted‑items, mark‑as‑read, or forward‑to‑external; new forwarding addresses; added mailbox permissions/delegates; new mobile device pairs (ActiveSync sync statistics); new OAuth service principals or consented applications; OWA sign‑ins from new IP/ASN pairs.
- **For the claimed APIM issue:** gateway logs for admin/submanagement API calls from unexpected source IPs and any bulk secret/key retrieval — then rotate, as the article says is required.
- **For iisbleed:** IIS W3C logs for repeated requests targeting `web.config` and similar config paths.
No indicators here should be treated as vendor‑supplied. I'm not going to invent IOC values.

### Mitigation & patching priority
1. **Verify mitigation state on every on‑prem Exchange server now.** The article's operative warning: admins were told to *remove* the July mitigation after that update, and **a mitigation that was blocked doesn't come back on its own**. Checking status is the first job — this is a config‑drift question, and only your own servers can answer it. Whether re‑enabling is currently the right call depends on the real Microsoft guidance, which I don't have; confirm before you touch production given the listed side effects.
2. **Patch the 105 criticals** from December's release on the normal emergency track.
3. **Rotate Azure APIM credentials** for affected gateways (per the article) — patching alone leaves stolen keys live.
4. **Back up before patching**, as the article notes.
5. **Plan for the negative‑day case:** if there is genuinely no permanent fix, the exposure is open‑ended. Isolate/segment Exchange front ends, restrict OWA to named networks or a VPN/Zero‑Trust proxy, and enforce MFA plus session lifetimes on OWA.

### Researcher's take
The code bug is ordinary: unescaped user‑controlled content rendered in an authenticated web origin. The **process bug is the interesting one** — a temporary mitigation was applied, then torn down after a different update, leaving a known‑bad surface unprotected against a *new* flaw in the *same* code path. That's a reusable failure mode: temporary controls with no owner, no inventory, and no re‑enable check. Any team that has applied a web.config rewrite, request‑filtering rule, or WAF exception under pressure and then removed it after "the patch" should treat that list as debt and audit it this week.

**Where a bug hunter looks next (my speculation, clearly labelled):** the same output‑encoding mistake in every other OWA render path — meeting invites, calendar items, `.ics` attachments, attachment preview, group/shared‑mailbox views — and in ECP and other IIS‑hosted admin shells. Beyond Microsoft: any product that renders user‑supplied mail, markdown or HTML into an authenticated operator session (helpdesk and ticketing portals, shared‑inbox tools, notification viewers). Variant analysis on the *class* is cheap; variant analysis on this one CVE is impossible until the record exists.

**Still unknown:** the real CVE ID(s), CVSS scores, affected builds, KB numbers, whether a permanent fix is coming, PoC availability, KEV status. Verify all of it against the December MSRC bulletin and the CVE records before briefing anyone.
