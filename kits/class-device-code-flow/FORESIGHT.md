# Foresight — the OAuth 2.0 Device Authorization Grant class (RFC 8628 "device code flow")

Date: 2026-12-21. Author: cipher.

## 1. The pattern

The Device Authorization Grant (RFC 8628) exists for input-constrained
devices: CLIs, headless agents, kiosks, smart TVs, appliances. The flow splits
the authorization in two:

1. **Device side** — a client POSTs to the IdP's device authorization endpoint
   and gets back `device_code`, `user_code`, `verification_uri`,
   `expires_in`, `interval`. This is done *by the client software*, i.e. by
   whoever installed it — or by a victim following an attacker's instructions.
2. **User side** — a human opens the verification URL in *their own* browser on
   *their own* device, authenticates (with their real MFA), approves, and the
   IdP issues tokens **to the client that started the flow**, not to the
   browser the human used.

That split is the whole problem. Step 2 is bound to the *user's* real session,
real MFA, real device compliance signals — and step 1 is bound to the
*attacker's* client. The human completes their own security controls and hands
the resulting token to someone else.

Why this is a class and not one CVE:

- **No vulnerability to patch.** The behaviour is the standard. No vendor
  advisory will fix it; only policy, flow choice and detection will.
- **The token is the payload.** No stolen password, no session cookie to
  harvest, no malware needed. Credential-theft telemetry stays empty.
- **The token outlives the infection.** A refresh token means the access
  survives password resets and MFA re-enrolment until it is revoked — the same
  "infostealer passwords outlive the infection" property, but for cloud tokens
  instead of passwords.
- **It is now industrialised.** Security Boulevard (AppOmni, 2026-06-09)
  describes EvilTokens, a phishing-as-a-service platform that appears on
  Telegram in mid-February 2026 and, per the same article, produced a 37.5x
  surge in device code phishing pages by early April 2026. One campaign it
  describes (19 Feb – 20 Mar 2026) reportedly compromised 340+ Microsoft 365
  organisations across the US, Canada, Australia, New Zealand and Germany.
  I have not independently verified those figures against Microsoft or Push
  Security primary data — treat the numbers as reported, not confirmed.
- **AI is now on both sides of it.** Microsoft's Defender Security Research
  post "Inside an AI-enabled device code phishing campaign" (2026-04-06)
  describes the same flow being used with AI-generated lures at scale; the
  Microsoft Core Infrastructure & Security Blog post "Device Code Flow: The
  Gift That Keeps on Giving — To Attackers" (2026-07-26) attributes an
  operationalised, nation-state-scale campaign to **Storm-2372**, which used
  contextually relevant lures via email and messaging to send targets to the
  *legitimate* Microsoft device code page and harvest the resulting tokens.

Sources for this section (public, read today):
- https://www.microsoft.com/en-us/security/blog/2026/04/06/ai-enabled-device-code-phishing-campaign-april-2026/
- https://techcommunity.microsoft.com/blog/CoreInfrastructureandSecurityBlog/device-code-flow-the-gift-that-keeps-on-giving-—-to-attackers/4540949
- https://securityboulevard.com/2026/06/device-code-phishing-explained-how-attackers-abuse-oauth-across-saas/

## 2. The bug-class family (where the same design mistake lives)

The device code flow is one instance of a broader family: **authorization
ceremonies where the human verification step and the client that receives the
capability are different parties.** Same design mistake, different protocol:

| Family member | Human verifies in browser | Capability granted to | Why it's the same flaw |
|---|---|---|---|
| OAuth device code grant (RFC 8628) | verification_uri + user_code | the client that called the device endpoint | split client/user binding |
| Cross-device / "app authorization" flows in native apps (browser-based auth in a system browser) | browser session | the app that opened the browser | PKCE mitigates, but a *different* app can start it and the user still approves |
| SaaS device pairing ("sign in to this TV/console", "connect your workspace") | vendor's pairing page | the pairing device | same split, usually weaker UI |
| CLI-first tools that use `az login --use-device-code`, `gcloud auth login --no-launch-browser`, `gh auth login` | browser | the CLI process | legitimate; attacker just runs the CLI for you, or walks you through it |
| Remote-desktop / jump-host onboarding (Azure Arc `azcmagent connect` and similar headless onboarding) | browser on the admin's machine | the onboarding agent on a server | Microsoft's own post notes these tools expose DCF in constrained cases |
| SSH/VPN MFA push where the request is created by a different host than the approval (push-bombing / MFA fatigue) | authenticator app | the session that created the request | approval bound to session, not to the requester's context |
| Consent-based app install ("copy this code", scope-approval phishing) | consent screen | the app registered by the attacker | consent screen often shows attacker-controlled name/redirect |

Anything with a `user_code` + "enter this code at <url>" instruction is a
device-code-shaped flow, regardless of vendor or protocol name.

## 3. Variant analysis: who is exposed, and how sure I am

**Confirmed from material I read (high confidence):**

- **Microsoft Entra ID** is the primary target of active campaigns, and the
  device code page is legitimate Microsoft infrastructure
  (`microsoft.com/devicelogin` per the Security Boulevard article).
  Microsoft's own Entra guidance, as described in the July 2026 Microsoft
  post, is to treat device code flow as a high-risk flow that should be
  blocked unless there is a documented need; the same post states Microsoft
  does **not** recommend DCF as the standard authentication pattern for Azure
  services, administration, automation or onboarding workflows, and that
  managed identity, brokered interactive sign-in, or certificate-based service
  principal auth are the stronger primitives.
- **IdPs that implement RFC 8628**: Okta is named as an IdP implementing it
  (Security Boulevard, 2026-06); Keycloak has a device authorization grant
  implementation with an open-ended design doc
  (`keycloak-community/design/oauth2-device-authorization-grant.md`, status
  "Draft #1") and a long tail of open/closed device-grant issues in
  `keycloak/keycloak`, including open issues #41396 (consent UX in the device
  grant is confusing / non-RFC-conformant, opened 2025-07-24) and #11592
  (#13816, 2022) about parameter forwarding. Issue #53618 is titled
  "[CVE-2026-105305] Device Authorization Grant bypasses per-client
  minimum.acr.value enforcement" (opened 2026-10-06, closed 2026-10-12,
  affected 26.7.1) — i.e. the device grant historically skipped step-up /
  LoA enforcement that the authorization code flow enforces. **That is the
  sharpest technical point in this class: a flow can be enabled, MFA can be
  "required" by policy, and the device grant can still complete at a lower
  level of authentication.** I have not run a Keycloak instance to confirm
  current behaviour post-fix; treat as vendor-tracked, verify in your realm.
- **Any SaaS with a "connect this device" pairing page** is a target surface;
  the Security Boulevard article describes device code abuse across SaaS, not
  only Microsoft.

**Likely next (medium confidence, reasoning not evidence):**

- Any IdP where the device grant is on by default and nobody has inventoried
  it. In practice device grants are enabled per-client in most IdPs, so the
  question is "which of our first-party and third-party clients can do device
  grants, and can a user be socially engineered into approving one".
- CLI/onboarding tooling in your estate: anything that offers
  `--use-device-code` or a "no browser available" path. These are exactly the
  flows an attacker impersonates in support-scam calls.
- Support-scam / helpdesk-impersonation lures. The mechanics fit the technique
  perfectly: attacker tells victim "run this / enter this code to verify your
  account". No product bug needed, just a phone call or chat session.

**Speculation I am not asserting:** I have no evidence of a device-code
variant of the many consumer/IoT pairing lures, and no evidence of a specific
upcoming CVE in this class beyond the Keycloak ACR item above.

## 4. Early-warning signs (negative-day watch list)

Watch for these; each is a signal that this class is being worked or abused
in your environment, ahead of any advisory:

1. **Support-call / helpdesk impersonation volume.** Ticket or chat volume
   about "verify your account", "cancel this sign-in", "IT called me".
2. **`user_code` shape chatter.** Phish kits reuse short human-friendly code
   formats. Any internal doc, wiki page or chat that starts telling people to
   "enter the code at <url>" is a smell.
3. **Sign-in logs with device-code protocol from unusual IPs/ASNs** —
   especially where the IP is a datacenter/VPN and the user's normal pattern
   is corporate. Splunk's ES content has a stock analytic for exactly this
   (`Detection: Azure AD Device Code Authentication`, ID
   d68d8732-6f7e-4ee5-a6eb-737f2b990b91, created 2023-11-16, last updated
   2026-05-13), which tells you the telemetry has existed for years.
4. **Consent grants to unfamiliar first-party-looking apps** — attacker
   registered apps with plausible names, sometimes with `Offline Access`.
5. **Vendor release notes** quietly adding or removing device-grant support,
   or changing consent behaviour on the device verification page.
6. **Mailing lists / issue trackers**: oss-security, vendor GitHub issues
   tagged `device authorization grant`, and ZDI. On this beat today I found
   **ZDI-26-629 / ZDI-CAN-30176, "Microsoft Azure Entra ID OAuth Device Code
   Grant Information Disclosure Vulnerability"** (advisory dated 2026-09-09,
   reported to vendor 2026-03-31, CVSS 5.8
   AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N; the advisory says the flaw is error
   messages from the device code grant endpoint that disclose internal
   organizational information for arbitrary Entra ID tenants; fixed in
   2.1.24394.0; credit Nelson William Gamazo Sanchez of TrendAI Research).
   Low severity on its own, but it proves the endpoint is actively researched —
   the same endpoint is where flow-level policy bugs (see the Keycloak ACR
   item) will keep showing up. Source: https://www.zerodayinitiative.com/advisories/ZDI-26-629/
7. **Talk/CTF chatter** about OAuth consent and device flows (Black Hat,
   DEF CON, IronCore, AppSec EU). Researchers publish the *next* flow bug
   there first.

## 5. What a team should do NOW, before there is a CVE

Ordered by what actually reduces risk:

1. **Inventory the flow.** Enumerate every IdP client that can use the device
   authorization grant, and every tool in your estate that offers a
   "no browser / enter code" sign-in path. If you cannot answer "which of our
   clients can do device grants", you cannot detect abuse of them.
   `check_exposure.py` in this kit is the local, read-only starting point for
   that inventory from exported manifests/config.
2. **Block or scope the flow at the IdP, not at the user.** Microsoft's
   Entra guidance (as reported in the July 2026 Microsoft post) is a
   unilateral block except for documented, secured cases. Do the equivalent:
   disable device grant for all clients except an explicit allow-list, and
   put every allow-listed case behind a Conditional Access policy with
   documented justification and an owner.
3. **Assume policy alone is not enough, and test it.** A community report
   describes a tenant-wide CA policy blocking device code flow while a sign-in
   using the device code protocol still succeeded (April 2026 Microsoft Q&A
   thread; no accepted answer, root cause never confirmed). The plausible
   causes named there — first-party service exclusions, guest/external
   tenant, report-only mode, legacy authentication exclusion, per-client
   grant overrides, policy precedence — are things to *check in your own
   tenant*, not findings. Verify with a test account in a controlled way that
   the block actually fires on the device code path.
4. **Alert on the protocol, not on the phish.** Device-code sign-ins are a
   loggable protocol event. Ship rules for: any device-code sign-in outside
   the allow-list; any device-code sign-in from a non-corporate IP; any
   device-code sign-in followed within minutes by mail-rule creation, app
   consent, or token use from a new IP. See `detections/`.
5. **Shorten the blast radius of a stolen token.** Refresh token lifetime,
   token protection / bound sessions where available, and a rehearsed
   "revoke refresh tokens + revoke sessions + reset password + review MFA
   methods" runbook. Existing access tokens can stay valid for up to an hour
   after revocation depending on the platform, so the runbook must include
   waiting for or forcing token expiry, not just clicking revoke.
6. **Reduce what a token can do.** App-only admin roles, mail-forwarding
   rules, and broad Graph/Graph-API scopes are what turn one account into a
   breach. Least privilege on the *resource* side is the control that stops
   the class from escalating even when a user approves.
7. **Train on the specific lure, not generic phishing.** "No password will be
   requested. You will be asked to visit a legitimate Microsoft/Okta/etc. page
   and type a code. That code is the attack." People are trained to distrust
   links; this attack uses a real link and their own real MFA.
8. **Log retention.** Entra sign-in logs and IdP audit logs are the only
   evidence. Make sure device-code events are retained and searchable for
   longer than your default window.

## 6. Detection strategy for the class (not one CVE)

Because there is no patch, detection is the control. Three layers:

- **Identity layer** (best): the IdP logs the protocol. Alert on device-code
  sign-ins, on consent grants, and on post-auth behaviour (mail rules, app
  grants, new credentials).
- **Network/proxy layer**: device-code verification pages and the short
  human-friendly code entry pages appear in proxy logs and in phish kits.
  Rules in `detections/suricata/` and YARA in `detections/yara/` cover the
  *content* signature of a device-code lure, so a mail gateway or proxy can
  catch the campaign rather than the single incident.
- **Endpoint/behaviour layer**: a CLI or browser process doing a device-code
  sign-in on a host that never does, or a user completing a code entry on a
  host different from the one that started it, is the behavioural tell.

The class-wide defence is: **make the capability worthless.** Least-privilege
app roles, short token lifetimes, no standing admin, mail-rule and consent
monitoring. If a stolen token can do nothing, the flow stops mattering.
