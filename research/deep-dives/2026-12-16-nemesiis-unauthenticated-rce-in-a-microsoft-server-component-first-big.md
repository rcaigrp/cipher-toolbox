<!-- dive, 2026-12-16 02:52 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · NemesIIS — unauthenticated RCE in a Microsoft server component, first big victim is Trend Micro's own partner portal**

**Confidence note up front.** I have no official CVE record for this item. The ID, the score and everything below come from The Record's article only. The article names it **CVE-2026-142748** and gives a severity of **9.8 out of 10**; I could not verify either against NVD/CVE.org, and no Microsoft/MSRC advisory text was supplied. Treat the ID, score and any version details as *reported, unverified* until you pull the December Patch Tuesday advisory. What the article does establish as reported: a critical Microsoft flaw, fix released "earlier this month" (Dec 2026), exploited in the wild, and Trend Micro's partner portal compromised with portal passwords stolen.

---

### What it is
- Per the article: an **unauthenticated remote code execution** in a Microsoft server-side component, named **NemesIIS** (the name points at IIS / a Microsoft web-facing server component, but the material never names the product, the module or the affected versions).
- Patch released by Microsoft "earlier this month"; exploitation followed quickly. The article says a **surge in attacks** since the fix shipped and that **several groups** are exploiting it, with "reports from numerous cybersecurity companies describing thousands of compromised customer environments around the world." No vendor reports are named, so treat the scale claim as uncorroborated in this material.
- The headline event: Trend Micro says hackers used it to pull **personal and company names, email addresses, usernames and portal passwords** from its **partner portal**.

### Attack vector & preconditions
As reported, and consistent with a 9.8 rating (under CVSS conventions that implies network-reachable, low complexity, **no privileges required, no user interaction** — my inference from the score, not from an official record):
- **Network**, internet-facing, **no authentication**, **no user interaction**. Preconditions are essentially: the vulnerable component is reachable from the internet.
- **Chainable with:** (a) anything behind the compromised host — internal reach, credentials on the box; (b) post-exploitation credential theft from the portal store → **login to the partner portal itself** → customer data and trust in the vendor; (c) web-shell persistence, which is the standard follow-on for unauth web RCE.
- The part that matters operationally is not the RCE, it's what the RCE stood next to: a **partner portal password store**. Stolen portal passwords convert a one-server compromise into a **customer-facing phishing and impersonation campaign** — which is exactly what Trend Micro is now warning about.

### Who is exposed
**Unknown from this material.** No product, no versions, no build numbers. That is the single biggest gap and you should close it before anything else on this list.
- Do not guess. Go to Microsoft's **December 2026 Patch Tuesday advisory / MSRC** and read which component got the emergency-or-regular fix, then map it to your inventory.
- Assume exposure wherever: (1) IIS / Microsoft web server roles are internet-facing; (2) **third-party vendor portals** (partner, support, reseller, ticketing) are on-prem behind a reverse proxy; (3) Microsoft server components in **DMZ or edge** positions, including appliances and vendor-shipped products that embed them.
- Note the class lesson: Trend Micro is a security vendor with mature tooling. Their internet-facing portal was still the way in.

### Exploitation status
- **In the wild: yes, per the article** — Trend Micro is a confirmed victim, and The Record reports multiple groups and "thousands of compromised customer environments" from unnamed vendor reports. The vendor count is unverified here.
- **Public PoC: not stated** in the material. Unknown to me. Assume exploitability is trivial until proven otherwise (unauth RCE, weaponised within days of the patch).
- **CISA KEV: unknown.** No KEV listing appears in this material — check the catalogue yourself.
- **Ransomware linkage: none stated.** Do not assume either way. Unauth RCE on internet-facing servers is routinely followed by ransomware deployment and mining; treat that as the plausible next stage, not a confirmed one.

### Vendor / company response
**Microsoft:** fix released "earlier this month" per the article; described elsewhere as rushed, but I have no advisory text. **No CVE ID, severity or version data verifiable from what I was given.**

**Trend Micro** (from their own notice, as reported by The Record and Japanese outlet ITmedia):
- Identified **>50,000 potentially vulnerable IT assets** across its operations; took steps to protect them.
- Detected and contained the attack early, **but one server was still compromised and data was stolen**. EVP Akihiko Omikawa at a Tokyo press conference: *"Even we had one machine compromised, despite responding at the speed of AI."*
- Remediation: **reset affected passwords**, contacting customers, says **no unauthorised logins detected with the stolen credentials**.
- Customer guidance: **change any portal password reused elsewhere**; **beware phishing emails impersonating Trend Micro**.
- Says products, services and contracts unaffected; says it is notifying relevant authorities (Japan's APPI regime is the likely path, though the article doesn't name it).
- **Not disclosed:** number of individuals affected, whether anyone outside Japan, when the compromise occurred, whether the exploited server was patched beforehand, and **how the portal passwords were stored**. No attribution.
- Minor housekeeping: the feed stamps this Dec 15 16:00 while the article dateline reads Dec 16 — Japan-time dateline, not a discrepancy in the facts.

**Assessment of the response:** reasonable speed, and the credential reset plus reuse warning is the right call. But the disclosure is thin in the ways that actually matter for defenders — no indicator of compromise, no timeline, no statement on hashing. A customer of theirs cannot write a detection rule from this.

---

### Detection
Everything below is **class-standard for unauthenticated web RCE + subsequent credential theft**, not derived from this article (which gives no IOCs).

1. **Patch-state first.** Internet-facing asset inventory joined against the December Microsoft advisory's affected component. Anything unpatched and reachable is an incident-in-waiting, not a finding.
2. **Web-tier anomaly hunt (IIS logs / WAF).** Mass scanning for unusual URIs against the vulnerable component in the days *after* patch release, 4xx/5xx bursts preceding a 200, unusual `POST` bodies to non-standard paths, requests with atypical user agents or with command-ish query parameters.
3. **Web shell / script-host behaviour.** New or recently modified files under web roots; `w3wp.exe` (or the relevant app pool) spawning `cmd.exe`, `powershell.exe`, `bash`, `certutil`, `bitsadmin`, `rundll32`, `mshta`; outbound connections from a web server to the internet.
4. **Post-compromise on the portal host.** New local accounts, added to privileged groups, scheduled tasks/services created, LSASS-access patterns, lateral auth to internal systems.
5. **Portal credential abuse (the Trend Micro-specific angle).** For every partner/customer portal: impossible-travel and new-ASN logins, spike in password-reset requests, logins from IP ranges that also appear in your web-shell telemetry. Force token/session invalidation on the portal, not just password resets.
6. **Brand-impersonation monitoring.** Look-alike domains and mail infra referencing the vendor; this is the predicted follow-on and it will hit *your* users.

Example hunt (adapt to your stack):
```
# web server spawning a shell interpreter — highest-signal single query
process_name IN ("w3wp.exe","httpd.exe","nginx.exe","java.exe") AND
parent_image IN ("*\\cmd.exe","*\\powershell.exe","*\\pwsh.exe","*\\bash")
| stats count by host, process_name, parent_image, cmdline
```

### Mitigation & patching priority
1. **Confirm the real component and versions** from Microsoft's advisory. Everything else depends on this. Do the mapping in hours, not days.
2. **Patch internet-facing instances first**, immediately after. If a fix is genuinely being raced, patch the edge before the internal estate.
3. **Reduce exposure while you patch:** put vendor portals behind auth at the edge (VPN, ZTNA, IP allow-lists, or a cloud access broker), not just behind the app's own login. Unauth RCE stops mattering if the component isn't reachable.
4. **Hunt before you trust the patch.** Patching does not remove a web shell or an account an attacker already made. Take the baseline and diff it.
5. **If you operate any partner/customer portal:** rotate stored credentials, confirm they're salted-hashed with a slow KDF (never reversible/encrypted-only), enable MFA on the portal, and pre-warn customers about password reuse and impersonation — do it in the same comms, not two weeks later.
6. **Threat-hunt your own vendor list.** Ask every security vendor whose portal you use, in writing: were you exposed, when, what data, what IOCs. Trend Micro's disclosure shows most can't answer usefully.

### Researcher's take
**How bad is it really?** The RCE is the boring part — unauth RCE on internet-facing server components is a known commodity and gets raced within days every time. The uncomfortable part is the **target selection**: a security giant's partner portal, with 50,000+ assets in scope, was hit while the vendor was still standing up its response, and one machine was taken anyway. That says the bottleneck is not tooling or detection maturity — it's **patch-latency window × internet-facing surface**, and no amount of AI-speed response closes a window you never knew you had.

**What I'd look at next, bug-class wise:**
- **Variant analysis inside Microsoft's server estate.** An unauth RCE in one web-facing component almost never lives alone. Look for the same flaw patterns — auth-check-before-parse mistakes, deserialisation of untrusted input, path traversal into a writeable directory, unsafe file upload handlers — in *sibling* components and in older, unmaintained ones. Silent fixes in December's release notes for components nobody highlighted are the thing to read.
- **The bug class behind "portal breach":** internet-facing apps that store **reusable, human-chosen credentials** for a business relationship. Those passwords are (a) reused by admins, (b) trusted by customers. Same design mistake is in every reseller portal, MSP portal and support ticketing system on the internet. The defence is not the patch — it's **not storing reusable secrets** (short-lived tokens, federation, MFA on the portal, per-customer scoping).
- **Negative-day prep.** If your MSRC mapping is still ambiguous tomorrow: treat "unknown internet-facing Microsoft server component" as at-risk, put edge auth in front of it, and hunt web shells now. Don't wait for a CVE number to justify isolating a box.
- **Open questions I'd want answered:** which component and versions; whether Trend Micro's server was patched pre-compromise (if not, this is a patch-latency story; if yes, it's a bypass story and far worse); password storage method; whether the stolen credentials were actually used (their "no unauthorised logins" is a negative claim over an unknown window); and attribution.

**Bottom line for a team:** verify the component today, put edge auth in front of every internet-facing server component and vendor portal this week, and treat any partner portal that stores reusable passwords as a breach-in-progress until you can prove otherwise.
