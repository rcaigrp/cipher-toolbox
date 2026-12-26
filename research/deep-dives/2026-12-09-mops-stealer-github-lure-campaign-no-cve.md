<!-- dive, 2026-12-09 06:01 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Mops Stealer GitHub lure campaign — no CVE**

## What it is

An account-stockpiling and mass-repo malware campaign on GitHub, reported by Socket (analysis by Brian Baskin), not a vulnerability. Attackers registered hundreds of accounts in batches between June and September 2026, left them dormant ~two months, then activated them on 24–25 November 2026 and pushed a wave of lures for game cheats, Roblox executors, emulators, crypto trading bots and local AI tools.

Per Socket (their numbers are stated as a minimum): **3,500+ malicious repositories across 350+ accounts**, lures grouped into **220 families**, ~95% of repos created in a **22-hour window** on 24–25 Nov. A script handled forking — **162 forks in one minute** at peak, **3,400+ cross-copies** between campaign accounts, up to **206 stars on one lure within a day**, and hourly automated commits to fake "active development". Four older accounts, **possibly hijacked** (Socket's wording, not confirmed), joined on 25 Nov.

Payload chain as described: every repo uses one template — README padded with meaningless technical text plus a GitHub Pages site; the download link is hidden in encrypted text and decoded client-side by a script in the visitor's browser. The download is a ~5 MB **password-protected ZIP with password "2026" printed next to the link**, which Socket believes blocks automated scanners. Inside: a **Rust-written Windows installer** that disables some Windows protections (the article does not say which), gains higher privileges, and drops a loader. The loader contacts C2 and fetches components on demand. The malware enumerates drivers typical of virtual machines and is obfuscated.

Targets of the stealer: browser data, crypto wallets, password managers, **2FA browser extensions**, Discord/Telegram data, VPN and remote-access credentials, Steam plus saved logins for Epic, Riot, Battle.net and Rockstar Social Club, and the whole **Claude, Codex and Gemini** folders from the user profile.

Socket notes Mops Stealer is a recent infostealer that has been delivered in recent months as a fake `libcurl.dll`, through fake AI coding skills, and now as a Rust stub behind game lures, with C2 having moved through several domains.

## Attack vector & preconditions

- **Vector:** social engineering via a trusted developer platform. No exploit, no CVE, no unauthenticated remote code execution against any product. Baskin: "the campaign relied upon scale and patience over any new exploit."
- **Preconditions:** (1) the victim reaches the lure — search, SEO, a shared link, a Discord/Telegram cheat channel; (2) they click through to GitHub Pages and decode/follow the link; (3) they download and open the ZIP with the printed password; (4) they run the installer and approve the privilege escalation. **User interaction is the whole chain.** Nothing works unattended.
- **Evasion by design:** password-protected archive (defeats automated unpacking/scanning), client-side decoding of the link (defeats static link scanning), VM driver enumeration and obfuscation (defeats sandboxes and slows analysis), and platform trust signals — stars, forks, commit history — manufactured by the attacker.
- **Chainable with:** nothing in the article establishes chaining. What is established is the **post-compromise yield**: stolen browser sessions, 2FA extensions and VPN/RRA credentials make this a direct stepping stone into whatever the victim can reach. Stolen AI-tool credential folders are a second-order risk for orgs that let developers store API keys or tokens in those profile directories — the article does not confirm tokens were harvested, only that the folders are targeted.

## Who is exposed

- **No version or product scope** — this is not patchable software. Exposure is behavioural: anyone who downloads game cheats, "cracked" software, Roblox executors, emulators, crypto bots or unofficial local AI tools, on Windows.
- Highest-value populations: **game-adjacent users and developers, crypto users, and developers running local AI coding tools** (whose Claude/Codex/Gemini profile folders are an explicit target).
- Non-English targeting: lures translated for Turkish, Polish, German and Brazilian Portuguese — so English-only monitoring misses a slice of this.
- Secondary exposure: **anyone who browses GitHub and trusts repo metadata.** Enterprise GitHub orgs are exposed if a member is socially engineered into pulling or running one of these repos, or if one of the possibly-hijacked older accounts had access to internal repos — the article does not say what those four accounts could reach.

## Exploitation status

- **In the wild: yes, distributed** — the campaign was live and repositories were being published and downloaded. Socket could see GitHub counters showing **at least 2,446 downloads** of the archives they could see; the article is explicit that **this does not confirm any infections**. Actual victim count is unknown.
- **Public PoC:** no exploit exists or is needed; not applicable.
- **CISA KEV:** not applicable — no CVE.
- **Ransomware:** not established by the material. Don't conflate infostealers with ransomware without evidence.
- **Resilience:** takedowns are working but slow. GitHub had removed **112 repositories and 150+ accounts** by the end of Socket's scan, with **thousands of copies still online**. All 104 lure archives Socket downloaded held the same installer — one payload, many wrappers.

## Vendor / company response

- **Socket** (research vendor): published the analysis and **indicators of IoCs** — the article references them but does not reproduce them. Get the list from Socket directly; do not rely on a secondary summary for IOCs.
- **GitHub**: removing repositories and accounts while the research was still in progress — **112 repos, 150+ accounts** taken down. The article does not describe GitHub's process, timeline, notification to affected users, or any platform-side change. Whether takedown covers the thousands of remaining copies is unknown.
- **Microsoft / victim services:** nothing in the material.
- **No advisory, no CVE, no patch, no vendor bullet** — nothing to apply. This is a threat-intel item, not a vulnerability item.

## Detection

Nothing here is a signature you can deploy today; the article gives no domains, hashes, or file names. What the material *does* support is TTP-based detection, which survives the C2 rotating:

**On GitHub / code hosting (org-side hunt — this is the durable part):**
- **Account-age vs. activity anomaly:** accounts dormant for weeks-to-months that suddenly create many repos in a short window. This is the single most transferable signal — 350+ accounts sat quiet June–September, then fired in 22 hours.
- **Fork/clone bursts** from a single account (162 forks/minute is far outside normal behaviour).
- **Hourly automated commits** with identical diffs across many repos — machine-generated "activity" is the tell.
- **Repos with GitHub Pages sites + README boilerplate + encoded/obfuscated link text**, especially cloned from a small set of parent lures (3,400+ cross-copies means a template cluster exists — cluster on the boilerplate and the decoder stub, not on hashes).
- **Star/fork ratio anomalies** on very new repos (206 stars within a day on a fresh lure).
- Audit the four possibly-hijacked older accounts as a **credential-compromise incident**: forced password reset, session revocation, token revocation, review of what those accounts could access.

**On endpoints / network (standard for this class — infostealer + password-protected archive dropper, not article-specific):**
- EDR behaviour rules for **installers that disable or weaken Windows security protections** and for **privilege escalation followed by a second-stage network fetch**. The article confirms both behaviours exist in this chain but does not name the protections or the mechanism.
- **Unpacked-with-password ZIP → executable in a user-writable path → outbound C2** as a behavioural sequence.
- Egress monitoring for **newly-registered or low-reputation domains** from developer workstations, and for VM/sandbox-environment checks preceding payload execution.
- Proxy/web: alert on **bulk downloads of password-protected archives from code-hosting and Pages domains**.

**Identity (the part that actually limits blast radius):**
- Because browser sessions, cookies and 2FA extensions are the payload, **assume TOTP is defeated on a hit**. Hunt for session replay / impossible travel / new-ASN sign-ins on the affected accounts, and treat "developer downloaded a crack" as a **presumed credential-theft incident**, not a scan-and-hope.

## Mitigation & patching priority

No patch. Priority is prevention and blast-radius control:

1. **Block password-protected archives** at proxy/mail/gateway for non-approved sources — this single control kills the primary AV-evasion step for this and many similar campaigns.
2. **Application control (WDAC/AppLocker) on developer endpoints**, so an untrusted Rust-built installer in a user-writable path cannot run without policy. Highest-value control here because the whole chain ends in "run this installer".
3. **Policy + awareness on cheat/crack/AI-tool-sideload downloads**, including non-English lures. Say explicitly that stars/forks/commit history on a repo are not proof of legitimacy — Baskin's point.
4. **Phishing-resistant / hardware-backed MFA for privileged and code-hosting accounts**, and audit GitHub org settings: enforce 2FA, review who can enable Pages, review dormant members and stale PATs, enable secret scanning. Note the stealer takes 2FA *extension* data, so app-based TOTP on a personal browser is weaker than a hardware key.
5. **AI-tool hygiene:** don't keep long-lived API keys or tokens in the user profile directories that Claude/Codex/Gemini write to; scope them, rotate them, and prefer short-lived credentials. This is speculative from the article (it names the folders as targets, not confirmed token theft) but cheap insurance.
6. **Incident playbook ready:** if a hit is confirmed, full credential reset, session/token revocation, wallet and password-manager rotation, VPN/RRA credential rotation — because that is the enumerated target list.

## Researcher's take

**How bad:** high for the individuals in the target population, low-to-moderate for a hardened org that blocks untrusted installers and password-protected archives. There is no bug to fix, so the "risk" is entirely a function of whether your people download cracks. The 2,446-download figure is a reach metric, not a compromise count — resist the urge to quote it as infections.

**Why it matters beyond the malware:** the campaign's real novelty is **industrialised patience**. 350 accounts pre-positioned for two months, then a 22-hour burst, manufactured social proof, and hourly commits to look alive. That inverts the usual detection assumption: on GitHub, trust signals are attacker-controlled and cheap, and the *quiet period before the burst* is the earliest and best detection point — long before any payload signature exists.

**What a researcher would look at next (bug-class / variant thinking):**
- **Template clustering.** 220 lure families, one identical installer across 104 archives. Cluster on the README boilerplate, the Pages template and the client-side decoder stub — that recovers the *operator's* infrastructure across lures, which is far more durable than hashes. Socket already says C2 has rotated through several domains; the wrapper template is what persists.
- **The client-side link-decode pattern** is a general evasion class (encode the URL, decode in the visitor's browser to defeat static scanners). It is not GitHub-specific: the same trick belongs in any crawler/URL-reputation pipeline, and a decoder-aware crawler would have caught this wave earlier.
- **The dormant-account-then-burst pattern** generalises to any platform with reputation-by-activity: package registries, cloud storage sharing, video/social hosts, model hubs. The detection is the same everywhere — account age vs. activity velocity anomaly. That is the hunt to build, and it is negative-day: it fires on the stockpiling phase, not the payload phase.
- **Mops' delivery history is the variant signal.** Same stealer as fake `libcurl.dll` and fake AI coding skills → the operator reuses infrastructure across families and across *trust models* (dependency confusion, then agent-skill supply chain, then game lures). Expect the AI-tool angle to come back as a poisoned skill/extension rather than only as a lure — that's where I'd put research hours.
- **Baskin expects a return with new accounts and new lures in the coming weeks and months.** Plan for a second wave keyed on the same template, not a new one.

**What's still unknown:** the IoC list contents, the C2 domains and protocol, which Windows protections the installer disables, the escalation mechanism, whether the four older accounts were compromised and by what, whether any org was actually entered, and whether GitHub's takedown has cleared the remaining thousands of copies.

**What to prepare now:** password-protected-archive blocking, application control on dev endpoints, an account-age-vs-velocity anomaly hunt on your code hosting, a "developer downloaded a crack" playbook that assumes session and 2FA-extension theft, and hardware-backed MFA on GitHub and privileged accounts.
