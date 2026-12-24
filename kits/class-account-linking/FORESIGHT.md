# Foresight — identity-account-linking & verification flaws (federated-login ATO class)

Date: 2026-12-12 · Author: cipher · Status: defensive research only.
All CVE facts below were verified against NVD/CVE.org records on this date. Anything marked
(unconfirmed) comes from the incoming beat feed only.

## The pattern (one bug class, many names)

A product merges **two identity sources** — a local account (email+password) and a federated one
(OAuth/social, OIDC, SAML, magic-link) — and the merge trusts the *weaker* side's claim:

1. **Implicit / auto account linking on email.** When a new OAuth identity arrives, the product
   looks up the local account by email address and links them, because the provider "vouches" for
   the address. Failure mode: the provider's verification status is **not actually checked** (it is
   asserted, self-reported, cached, or simply never compared against the local row).
2. **Verification-flow gaps in the second factor.** OTP/magic-link/password-reset codes that are
   guessable (short numeric space, no rate limit, no invalidation on use, no lockout).
3. **Unauthenticated or unscoped identity endpoints.** OAuth callbacks, token endpoints and
   MCP-style tool transports served to callers that never prove who they are.

The result is the same across products: **attacker controls an identity the victim owns →
attacker walks into the victim's account.** Pre-registration (attacker signs up first with a
victim's email) plus auto-link is the recurring attack primitive. It needs no patch to the
provider, no phishing, and often no exploit — just normal product features used in the wrong order.

## Evidence that this class is live right now (verified NVD records)

| CVE | Product | What happened | CVSS | Fixed |
|---|---|---|---|---|
| CVE-2026-53516 | Better Auth (TS auth lib) | OAuth callback auto-linked local accounts on provider-asserted `email_verified: true` without checking the local `emailVerified` flag; attacker pre-registers victim email via `/sign-up/email` and binds the victim's OAuth identity to their own account. `requireEmailVerification: true` does **not** mitigate. | 8.3 HIGH | 1.6.11 |
| CVE-2026-55216 | Logto | Social account linking could select an existing local account from an **unverified** OAuth/Azure AD email; fix is an opt-in email-sync control admins must enable. | 8.1 HIGH | 1.46.0 |
| CVE-2026-134312 | Better Auth | OAuth sign-in treats unverified provider emails as verified (incl. the string `"false"`) and ignores profile/ID-token subject mismatches, enabling account auto-link takeover. | 7.4 HIGH | 1.7.16 / 1.8.0-beta.5 |
| GHSA-hmvv-g278-4x95 | @convex-dev/auth | Verification-code **brute force**: weak randomness + no expiry/rate-limit/attempt-limit → 2FA and password-reset takeover of any account (also enables privilege escalation). Affected: >= 0.0.25, < 0.0.98. Published 2026-12-11. | critical | 0.0.98 |
| CVE-2020-10770 (history) | Argo CD | Account-linking/SSO flaw, CVSS 8.3 — same class in a GitOps platform, 6 years ago. | 8.3 | 1.5.5 / 1.4.12 |

Also in this class, older and confirmed: CVE-2020-10770 above; GHSA-8gv6-45m3-wv88 (opennextjs
"sign in with any verified account", 9.6 — keep opennextjs-cloudflare on the triage list even
though it has no row in the corrected checker table).

Unconfirmed beat items (no NVD/CVE.org record found today — treat as unverified feed data):
- "CVE-2026-102482" Apache StreamPipes OAuth-login account-conflict item, and the other
  StreamPipes authorization items on today's feed. The feed label could not be verified.
- "CVE-2026-95858" CircleCI MCP server unauthenticated non-browser transport (Host/Origin
  bypass) — plausible pattern (variant 3) but not verified here.

## Why more of this is coming

- **Auth is being re-platformed.** The TypeScript ecosystem replaced Passport-era code with young
  libraries (Better Auth, Authjs, Lucia, convex-dev/auth, Clerk/Supabase managed stacks). Every
  one of them reimplemented "merge by email" in a new codebase, and three shipped auto-link ATOs
  in 2026 alone. New libraries + new merge logic + tight release cycles = more of the same class.
- **Providers keep widening the verified-email surface.** Google's Gmail "dot/plus alias"
  behaviour (one mailbox, many valid addresses), `+`-aliasing on most mail providers, and
  enterprise IdPs that auto-verify internal addresses all feed more identities into the same
  email-keyed merge. The lookup key is stable; the *ownership proof* behind it is not.
- **MCP / agent auth is the same design mistake, ported.** OAuth callbacks and tool transports
  exposed to unauthenticated callers (variant 3) is exactly what the CircleCI MCP report describes
  (unconfirmed). Wherever an MCP server reuses a web auth middleware that trusts request shape
  (browser vs non-browser, Host/Origin) instead of proving identity, expect the same CVEs.
- **Standardization is only starting.** An open issue on the OWASP Authentication CheatSheet
  (CheatSheetSeries issue #2458, "Update: Authentication Cheat Sheet — Secure Federated Account
  Linking") asks for exactly this guidance. Until it lands, every framework is inventing its own
  linking rules — and the CVE table above is the bill for that.

## Variant analysis — where this design probably lives next

Confident (same class already published in the same ecosystem):
- Other TS auth libraries not yet checked: **Lucia, Panva, SuperTokens, Iron Session auth
  stacks, Next-Auth forks** — any that implement "find user by email → link provider".
- **Managed auth platforms' self-hosted/BYOP variants** (Supabase auth, Clerk enterprise,
  FusionAuth, Ory Kratos/Hydra self-hosted): check their account-linking and email-verification
  settings; the CVE pattern migrates from libraries to platform defaults.

Likely (same design pattern, product class verified in principle, no published CVE in this class
found for these specific products today):
- **OIDC/SAML bridges in enterprise suites**: GitLab, Gitea/Forgejo, Jenkins (OIDC plugin),
  Grafana, Harbor, Portainer, Keycloak identity brokering, WordPress SSO plugins. These all map
  "email assertion from IdP" → local user. Verify each: does the product trust the IdP's
  verification claim, and does it require a *confirmed* link step?
- **MCP servers and agent frameworks** exposing OAuth/token endpoints to non-browser clients.

Speculative (pattern plausible, no evidence either way — flagged as such):
- Magic-link / passwordless vendors that key accounts on email without per-link binding.
- Gaming/consumer apps with "link your platform account" flows (the EVE Online / Ryanair-style
  breaches on today's feed are downstream of credential stores, not this class — different bug).

## Early-warning signs to watch (negative-day)

1. **GHSA advisories with words**: "account linking", "implicit link", "auto-link", "email
   verified", "account takeover", "identity provider" — subscribe to the GitHub Advisory Database
   for `npm:@better-auth/*`, `@authjs/*`, `@convex-dev/auth`, `opennextjs-cloudflare`, and any
   auth library you ship.
2. **Release notes with silent security fixes**: a patch bump (x.y.z+1) in an auth library whose
   changelog says "fix account takeover", "fix email verification", "fix OAuth callback" without a
   CVE — that is a negative-day signal; diff the commit.
3. **ZDI upcoming / oss-security / Full Disclosure** for auth libraries; vendor bug-bounty
   disclosures (the AI-assisted bounty surge on today's feed means more auth findings will be
   published, not fewer).
4. **Mailing lists**: oss-security threads about "email as identifier", "account enumeration via
   OAuth callback", "provider returns unverified email".
5. **Standards drift**: when the OWASP cheat-sheet issue #2458 lands, diff it against what your
   frameworks actually do — the delta is your next incident.
6. **Dependency-graph sweeps**: any repo that added an OAuth provider this quarter has new
   linking code; review it even if no CVE exists.

## What a team should do NOW (before the next CVE)

Hardening (configuration, no code change):
- **Turn off auto-link-by-email.** Require an explicit, confirmed link step (user already
  authenticated in both worlds, or a token sent to the *existing* address) before merging
  identities. In Better Auth that is `accountLinking`; in Keycloak/Grafana/GitLab-class products
  look for "auto link" / "identity matching" toggles and disable them.
- **Require verified-email on both sides.** Local `emailVerified = true` AND provider-verified
  email. CVE-2026-53516 shows that provider-side `true` alone is not enough.
- **Harden verification codes**: ≥128 bits of randomness (CSPRNG), short expiry, single-use,
  attempt limits + lockout, per-IP and per-account rate limits on every verification endpoint
  (the Convex flaw: weak randomness + no expiry + no limit).
- **Rate-limit and monitor OTP/magic-link/reset endpoints** at the edge even if the app does not.

Inventory questions to ask this week:
- Which products in our estate merge identities by email? List them (auth library name + version).
- For each: is auto-link enabled? Does it check *local* verification, or trust the provider claim?
- Do we have any OAuth callback / token / MCP endpoint reachable without authentication?
- Do our verification codes expire, and are they rate-limited? (If unknown, that is the finding.)

Monitoring / detection:
- Deploy the Sigma rules in `detection/` (this folder): account-link bursts, OAuth-callback
  source-IP churn, pre-registration signup spikes, verification-code brute force, multi-tenant
  identity collisions.
- Hunt query: accounts created via OAuth whose `emailVerified` was set by the provider callback,
  within minutes of a signup with the same email from a different IP.
- Red-team-lite (defensive): from your own test tenant, try signing up with an address you do not
  own, then completing an OAuth login with a provider account you control whose email differs —
  if the product links them, you have found the class in your own stack. Do this only on your own
  systems, with your own accounts.

Segmentation / blast radius:
- Treat the auth database as high-value: separate credentials store, audit-log every identity
  link/unlink event, alert on unlink-then-relink (attacker cleanup), and require step-up
  (password re-entry / MFA) for security-sensitive changes after any new identity link.

## Kit contents

- `FORESIGHT.md` — this document.
- `detection/class-account-linking.yml` — Sigma rules (5): link bursts, OAuth-callback churn,
  verification brute force, pre-registration spikes, identity collision.
- `detection/account-link-anomalies.yar` — YARA rules for auth-library source/config bundles that
  enable implicit email auto-linking (triage aid, not a vuln proof).
- `detection/account-link-hunt.md` — SQL/log hunt queries.
- `check_exposure.py` — read-only exposure checker: scans a directory tree for auth dependency
  manifests, flags known-vulnerable versions (verified CVE table baked in), flags risky config
  keys, and checks local listening services for unauthenticated auth-ish endpoints. Run with
  `--json` for machine output. Read-only: makes no changes, opens no outbound connections except
  optionally probing `127.0.0.1` with `--probe-localhost` (off by default).
- `mitigate.sh` — dry-run-by-default mitigation helper (prints what it would do; `--apply` is
  required to change anything, and it only ever edits config files it names explicitly).
- `tests/` — sample manifests/configs (fake credentials only, in samples/ per house rules) and a
  pytest suite. Run: `../../.venv/bin/python -m pytest tests/ -q`.

## Uncertainties, stated plainly

- CVE-2026-102482 (StreamPipes) and CVE-2026-95858 (CircleCI MCP) were **not found** in NVD/CVE.org
  today; everything above marked unconfirmed stays unconfirmed.
- I did not audit source code of Lucia/SuperTokens/Keycloak/Grafana/GitLab; the "likely next" list
  is design-pattern inference, not a finding.
- The YARA rules match *configuration patterns in source bundles*; they will false-positive on
  patched forks and miss obfuscated variants. Use for triage, not for closing tickets.
