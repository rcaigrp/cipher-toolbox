<!-- dive, 2026-12-23 11:18 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · KEV drop 2026-12-23 — Movable Type RCE + Quantum CatDV auth-bypass→SQLi chain**

## What it is

CISA added four CVEs to the KEV Catalog on 23 Dec 2026, "based on evidence of active exploitation." Two products, two distinct bug classes:

| CVE | Product / class | CVSS (NVD) | Record status |
|---|---|---|---|
| CVE-2026-125615 | Six Apart Movable Type + PowerCMS — OS command injection | 9.3 CRITICAL | Undergoing Analysis, published 2026-12-01 |
| CVE-2026-144980 | Six Apart Movable Type — observable discrepancy (info disclosure) | 8.7 HIGH | Undergoing Analysis, published 2026-12-23 |
| CVE-2026-156441 | Quantum CatDV Server — "Missing Authentication for Critical Function"; record text: does not properly restrict account creation, attacker can create an account (e.g. admin) and gain authenticated access | no CVSS yet (not in NVD) | CVE.org PUBLISHED 2026-12-21 |
| CVE-2026-156442 | Quantum CatDV Server — CISA CWE title: SQL injection; NVD text: "allows authenticated users to degrade confidentiality and integrity via the network" | 7.7 HIGH | Undergoing Analysis, published 2026-12-21 |

Version facts stated in the records: CatDV **before 10.8.1** for both CatDV CVEs. **No affected-version information is given for either Movable Type CVE** — don't assume your install is or isn't in scope; that has to come from the vendor.

Note the CWE labels don't fully match the descriptions: 156441 is titled "missing authentication" but described as an account-creation authorization gap; 156442 is titled SQL injection but described generically as "degrade confidentiality and integrity." Treat the descriptions as the substance and the CWE titles as triage buckets. Three of four NVD records are still "Undergoing Analysis," so scores and wording can move.

## Attack vector & preconditions

- **CVE-2026-125615:** remote, **unauthenticated**, network. A "specially crafted request to `mt-wizard.cgi`" may execute an arbitrary OS command. No user interaction. Preconditions: a reachable Movable Type/PowerCMS web front end with that CGI endpoint exposed. Impact is code execution in the web-service context.
- **CVE-2026-144980:** remote, unauthenticated, network. Described only as "may allow … to obtain sensitive information" — an observable-discrepancy bug class (CWE-204), i.e. valid vs. invalid inputs produce different responses/timings. No statement of *what* data leaks in the material.
- **CVE-2026-156441:** remote, unauthenticated, network. Attacker creates an account — the record explicitly names an administrator account — then uses it for authenticated access. This is an auth-bypass by primitive design: you don't need credentials, you *manufacture* them.
- **CVE-2026-156442:** **authenticated** user required, network, degrading confidentiality and integrity; SQL injection per CISA's CWE title.

**Chainable with what (inference from the records, not stated by CISA):**
- The two CatDV CVEs share one version bound ("before 10.8.1") and one exploitation window ("in the wild in December 2026"). Read together they form a complete kill chain: unauthenticated admin-account creation (156441) → authenticated session → SQL injection (156442) → data access/modification. Their appearance in the same KEV drop is consistent with a single actor or kit walking that path. Also: **any account already in CatDV should be treated as potentially attacker-created** — the "authenticated user" precondition for 156442 is satisfied by 156441.
- Movable Type RCE → typical CMS post-exploitation on a public host: webshell/persistence, config and DB-credential theft from the app's own files, pivot inward. Pair with 144980 for enumeration of valid identities/tokens if the leak turns out to cover credentials or session material — unconfirmed.

## Who is exposed

- **Movable Type / PowerCMS:** self-hosted publishing/CMS estates — publishers, agencies, universities, corporate comms and blog platforms. These are long-lived, infrequently patched, and often sit on internet-facing nginx/Apache with legacy CGI paths left enabled. **Versions unknown from the supplied material.**
- **Quantum CatDV Server < 10.8.1** (formerly Square Box/Squarebox CatDV). The records don't describe deployment topology. Researcher context, *not* from the material: this is a media/asset-management product line, typically a small-footprint install with a web/admin interface and privileged accounts, frequently reachable from vendor/partner networks or over the edge for remote review. Treat exposure as **unknown until you inventory it** — if it is internet-facing, it is squarely in BOD 26-04's "total control post-exploitation" bucket.

## Exploitation status

- **All four: active exploitation, per CISA KEV.** That is the confirmed fact.
- **CatDV both:** the CVE records themselves say "as exploited in the wild in December 2026" — independent corroboration from the CNA record, not just the KEV listing.
- **Movable Type:** the KEV listing is the exploitation evidence in the material. Note the timeline gap: **CVE-2026-125615 was published 2026-12-01 and KEV'd 2026-12-23** — three weeks of KEV-less exposure for a 9.3 unauth RCE. CVE-2026-144980 was published and KEV'd the same day.
- **Not known from the material:** public PoC/exploit code availability, named threat actors, ransomware association, and whether CISA recorded these as automatable. Do not repeat assumptions here.

## Vendor / company response

**Nothing in the supplied material.** No Six Apart advisory, no Quantum advisory, no patch notes, no disclosure timeline, no vendor statement on default exposure. What can be derived:
- CatDV: fixed in **10.8.1** (both CVEs say "before 10.8.1"). That is the only concrete remediation version available anywhere in the record set.
- Movable Type: **no fixed version stated.** Get it from Six Apart directly; if a Movable Type release note ships a silent security fix without a CVE reference, that is the patch signal.

Process read: a 9.3 unauth RCE sitting un-KEV'd for three weeks, plus two NVD records still "Undergoing Analysis," means official guidance for the Movable Type pair is likely to lag. Plan mitigation, not just patching.

## Detection

None of this comes from the supplied material — it is standard detection for these bug classes, written to run on logs you already have.

```
# 1) Movable Type: any hit on the named CGI endpoint, then any shell metachar in the request
#    (access log / WAF; regex on URI + query string)
uri:(*mt-wizard.cgi*)
and q:"%7C" or q:"|" or q:"%3B" or q:";" or q:"%60" or q:"`" or "%24%28" or "$(" or "&&" or "%0A"
# action: treat ANY request to mt-wizard.cgi from an unexpected source as an incident,
# not just those with metacharacters — the crafted request need not look like a shell line.

# 2) EDR/auditd: web tier spawning a shell or interpreter (the RCE landing)
parent.image IN (httpd,nginx,perl,php-cgi,lighttpd) AND
child.image  IN (sh,bash,dash,zsh,perl,python,python3,curl,wget,nc,base64,chmod,certutil,powershell)

# 3) CatDV: unauthenticated account creation + immediate privileged use
- new user/account creation events, esp. role=admin, from source IPs that never
  previously authenticated to the app; account created and first data query < 60s later.
- SQLi in the app's own request log (authenticated surface): ' UNION SELECT, sleep(/benchmark(,
  stacked ';', '--' terminators, encoded variants; DB-side: app DB user issuing DDL or
  cross-schema reads it never does normally.

# 4) CVE-2026-144980 (observable discrepancy): enumeration shape, not content
- one source, high request rate, sequential/enumerated identifiers, bimodal response
  length or status split (two distinct responses for "same" request type), low jitter.
```

Because BOD 26-04 explicitly sets expectations for **checking whether the system was compromised before the patch was applied**, the right non-federal posture for these four is forensic-first: hunt the endpoint hits and the account-creation events on hosts you already patched, before declaring the fix done.

## Mitigation & patching priority

1. **CVE-2026-125615 (Movable Type RCE) — act today, version-independent.** You cannot verify scope from the record, so mitigate by exposure: **remove or ACL `mt-wizard.cgi` at the web server** (deny-by-default for legacy CGI/wizard/install/upgrade paths), restrict the admin tree to allow-listed IPs/VPN, and hunt hits retroactively. Patch as soon as Six Apart names a fixed build.
2. **CVE-2026-156441 + 156442 (CatDV) — patch to 10.8.1 now.** Known fixed version, confirmed in-the-wild, and the pair yields total application control. Immediately after patching: **enumerate every CatDV account and revoke those you can't attribute**, force credential resets, and rotate anything CatDV stores or can reach. If it can't be patched this week, put it behind an auth proxy/VPN and remove direct internet reachability.
3. **CVE-2026-144980 (Movable Type info leak) — same maintenance window as #1.** Lower standalone impact than an RCE, but it is the kind of leak that converts a slow recon phase into account takeover. Same exposure reduction applies.

Both Movable Type items and both CatDV items qualify under BOD 26-04's stated priority ("publicly exposed assets that grant total control post-exploitation") — the "defer lower-risk vulnerabilities" carve-out does not plausibly apply to this drop.

## Researcher's take

**How bad it really is.** The Movable Type entry is the headline number (9.3, unauth, network, command injection) but the operationally worse pair is CatDV: an unauthenticated *admin account creation* is a permanent, low-noise foothold — it survives a patch only if you also audit accounts — and it hands the attacker exactly the authenticated context the following SQLi needs. Two KEV'd CVEs from one vendor, same version bound, same exploitation month, is the signature of a working chain, not two independent bugs. The one thing that would raise severity further is if CatDV instances are commonly internet-facing; the supplied records don't say, and I'm not going to guess.

**What's still unknown:** Movable Type affected/fixed versions; KEV due dates and required-action fields (not in the alert text); PoC availability; ransomware linkage; what 144980 actually discloses; whether `mt-wizard.cgi` ships enabled by default in current Movable Type installs.

**Where a bug hunter looks next — same class, same codebases:**
- **Movable Type, command-injection class:** grep the tree for `system`, `exec`, backticks, `open3`, `popen`, `IPC::Open*` and taint-trace every parameter. The tell-tale pattern is *install/wizard/upgrade/migration* endpoints — they're often intentionally pre-auth because "you need them to install," which is precisely how CVE-2026-125615 exists. Assume sibling endpoints (`*-wizard.cgi`, upgraders, importers, rebuild/asset-processing hooks that shell out) share the flaw until proven otherwise.
- **The observable-discrepancy class:** a 204-class bug in a CMS is usually the front half of something. Diff login, password-reset, token-introspection and object-fetch responses for length/status/timing deltas; the same author who found one discrepancy usually finds three.
- **CatDV, authorization class:** an account-creation gap on a management surface implies the management API isn't uniformly auth-gated. Enumerate every non-data endpoint — user create, invite, password reset, licence, config/backup import-export — and check each for missing role checks. Auth-required SQLi then becomes a whole-codebase parameterisation audit.
- **Defence for the class, not the CVE:** pre-auth management endpoints removed at the web-server layer (not app layer), EDR rule for web-tier process spawning, and inventory-driven alerts for "new privileged account in an app that never creates accounts."

**Negative-day prep:** with three of four NVD records still "Undergoing Analysis," expect descriptions and scores to change and expect vendor advisories to land late. Watch for (a) silent Movable Type release-note fixes with no CVE, (b) a CatDV 10.8.1 release note, (c) follow-on KEV additions from the same two products — CISA's alert explicitly invites nominations, and second waves from an actively exploited product are the norm. CISA also flags a new **BOD 26-04** replacing flat KEV deadlines with risk-based triage keyed on exposed assets giving total control; if your governance follows federal practice, your SLA logic needs re-mapping now, not when the next audit lands.

I can package items 1–4 above as a tested kit (`kits/kev-2026-12-23-movabletype-catdv/`: Sigma for the CGI-command-injection and web-tier-spawn behaviour, a Suricata rule for `mt-wizard.cgi` access, an account-creation hunt query for CatDV, plus a read-only exposure check and a dry-run-by-default web-server deny rule) — say the word and I'll build and test it.
