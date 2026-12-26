<!-- dive, 2026-12-14 14:15 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · Popup Maker poisoned "community notices" feed → admin-session takeover (no CVE id in this item)**

## What it is
A supply-chain compromise of a *trust channel*, not a code flaw in the plugin itself. Popup Maker (WordPress plugin, ~600,000 installs) versions **1.17.1 – 1.24.0** fetched "community notices" from a vendor-controlled feed and rendered them in the wp-admin dashboard. Attackers poisoned that feed with a malicious **global notice** containing JavaScript that ran when an administrator opened a dashboard page. The JS loaded from a look-alike domain, `wpopupmakerr[.]com`, and used the admin's already-authenticated session to install and activate a rogue plugin.

Per Wordfence's quoted static analysis, the loader: obtains WordPress's plugin-upload security token → downloads an attacker-chosen ZIP → uploads/replaces a plugin → activates it → calls its status endpoint → exfiltrates returned **credentials and a passwordless login URL**; and if it is later handed a working file-manager endpoint and token, writes a **PHP probe under `wp-content/uploads`**. The dropped plugin is disguised as **"WP Uploads Manager"**, adds **hidden administrator accounts**, and provides PHP code execution and file management.

## Attack vector & preconditions
- **Remote, unauthenticated to the feed; authenticated to execute.** No CVE, no unauthenticated RCE. The attacker needs an admin to log in and view a dashboard page while the poisoned notice is served and un-cached.
- **User interaction:** one normal admin page view. No click-hijack, no plugin-install consent prompt.
- **What it chains into:** admin session → arbitrary plugin install → PHP execution + credential theft → persistent hidden admin → full site takeover. From there: defacement, SEO spam, malware hosting, use of the site as a pivot.
- **The interesting primitive is the token:** the fact that a page-context script could obtain the plugin-upload security token implies it is reachable from an authenticated admin page (inline JS var or an unauthenticated-for-nonce AJAX endpoint). That is worth verifying independently — it is the piece that turns "annoying injected JS" into "code execution."

## Who is exposed
- **Popup Maker Core 1.17.1 – 1.24.0.** 1.25.0 removed the remote-notice mechanism entirely.
- BleepingComputer cites WordPress.org: roughly half of installs are below 1.25 → **~300,000 sites exposed**.
- Typical deployments: marketing/e-commerce/agency sites using popups for newsletters, lead capture, promos. Agencies and managed-WP hosts running the plugin across many client sites are the amplifier — one poisoned feed hits the whole portfolio at once.

## Exploitation status
- **In the wild: yes.** First reported malicious plugin upload **Dec 13, 23:02 UTC**; the malicious notice was **still being served Dec 14, 03:58 UTC**. Whether it is still served as of writing is **not stated** in the material — treat it as live until you check.
- **Public PoC:** not mentioned. **KEV listing:** no CVE, so no KEV entry. **Ransomware linkage:** nothing in the material. **Attribution:** none; Wordfence explicitly does **not** link this to last week's ExtendThemes feed compromise despite the near-identical technique (poisoned notice feed → admin JS → rogue plugin → hidden admins).
- Note the pattern, not the actor: ExtendThemes, Popup Maker, and (per the article's related-links list) Rank Math are all "poisoned plugin distribution/update channel" cases in a short window.

## Vendor / company response
- What we know: **1.25.0 is out and no longer fetches remote notices.** The material does **not** say whether 1.25.0 shipped *before* or *because of* this incident, whether the vendor issued a statement, whether the poisoned feed was taken down, or who controls that feed. All unknown.
- Wordfence's guidance: update to **1.25.0 from outside the WordPress dashboard** (the article gives no reason; my inference is that the poisoned notice renders on dashboard pages, so the in-dashboard updater is exactly the path the payload wants you on). Update alone does **not** remove the rogue plugin, rogue admins or other remnants — clear cached notices and do a full compromise review.

## Detection
Nothing in the supplied material provides file hashes, the rogue plugin's actual slug, or a full IOC set — the only indicator given is `wpopupmakerr[.]com` (and it is described as *a* look-alike, so assume variants exist). Treat the below as leads for this bug class, not signatures:

- **Egress/DNS on admin workstations and VPNs**, not the web server: the JS runs in the admin's browser. Lookups for `wpopupmakerr[.]com` and other `*popupmak*`-lookalikes from an admin's IP are the highest-fidelity network signal.
- **Scope by time:** every admin login + dashboard view between **Dec 13 23:02 UTC** and now, on any site running ≤1.24.0.
- **WP-CLI triage (standard for this class, not from the article):** `wp user list --role=administrator` diffed against an expected roster; recent `user_registered` timestamps; `wp plugin list` diffed against a known-good manifest (look for anything named or resembling an uploads/file manager); filesystem sweep for `*.php` under `wp-content/uploads` and unexpected plugin directories.
- **Server logs:** requests to a plugin path that is not in your manifest; any request that looks like a status/handshake endpoint on a freshly-activated plugin; POSTs to plugin-install/admin-ajax endpoints from a session that also pulled third-party JS.
- **Assume credential compromise** for anyone who viewed the dashboard in that window: rotate passwords, revoke sessions/tokens, enforce MFA.

## Mitigation & patching priority
1. **Popup Maker ≥1.25.0 on every site, applied outside wp-admin** (WP-CLI/SFTP/host panel). Highest priority on sites where an admin logged in after Dec 13 23:02 UTC.
2. **If you cannot patch now:** deactivate the plugin, or block the notice feed domain at egress. Patching to 1.25.0 removes the fetch path but leaves prior compromise intact.
3. **Full IR on any hit:** rogue plugin removal, administrator-account audit (including hidden/capability-only admins), uploads-dir PHP sweep, credential rotation, file-integrity diff.
4. **Class-wide:** any plugin/theme that pulls remote content into wp-admin is an execution channel you do not control. Where feasible, add a restrictive CSP for `/wp-admin`, and treat "remote notice / remote config / license-check" endpoints as untrusted input.

## Researcher's take
The CVE-less nature of this is misleading — it's arguably worse than a CVE. There is nothing to patch in the code; the vulnerability is an architectural trust decision (vendor feed = code execution inside authenticated admin sessions), and the fix was to *delete the feature*. Realistically: high impact, narrow blast radius. It needs a logged-in admin and an un-cached dashboard view, so this is not蠕蠕-like mass exploitation — but ~300k exposed sites, a trivially achievable trigger, and full PHP exec + hidden admins as the payoff puts it firmly at **high** for anyone running it.

Where a bug hunter looks next, in this class:
- **Variant analysis on the pattern:** grep the plugin universe for remote JSON/HTML fetches whose response reaches `innerHTML`, `eval`, `document.write`, or a postMessage handler in wp-admin. Third-party "announcements", "quick start", "survey", "weather/news widget", "license/activation status" blocks are the usual homes.
- **The token question:** is the plugin-upload security token exposed to any script running in an admin page, and are the upload/activate AJAX actions protected by capability checks *and* a nonce that can't be read cross-origin? If yes, this is a whole-product-class RCE primitive, not one vendor's problem.
- **The status endpoint that returns credentials:** an endpoint handing back credentials plus a passwordless login URL implies a missing capability check somewhere in that dropped plugin. Worth finding out whether that shape is copied from a legitimate framework many plugins use.
- **Negative-day signal to mine now:** search recent release notes/changelogs of popular plugins for *quiet removals* of "remote notices", "community updates", "announcements", "remote config". Vendors who know a feed was poisoned often rip the feature out silently rather than publish an advisory — that removal is the disclosure, and it tells you which products had the same design.

Unconfirmed / still unknown: vendor identity and statement, whether the feed is still serving the payload, 1.25.0's release timing relative to the incident, the full IOC set, and any attribution.
