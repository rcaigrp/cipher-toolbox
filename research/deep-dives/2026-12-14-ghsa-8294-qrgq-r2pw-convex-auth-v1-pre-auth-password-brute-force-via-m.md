<!-- dive, 2026-12-14 08:39 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · GHSA-8294-qrgq-r2pw — Convex Auth v1: pre-auth password brute force via missed sign-in rate limit**

No CVE ID exists in this material — track it as GHSA-8294-qrgq-r2pw / npm `@convex-dev/auth`.

## What it is
- `@convex-dev/auth` up to 0.0.98 (Convex Auth v1) does not apply its failed sign-in rate limit to **every** path that checks a password.
- Consequence per the advisory: an unauthenticated attacker who knows a target's email (or account ID) can guess that password without a limit, **even when the account is locked after failed sign-ins**. A correct guess signs the attacker in as that user.
- GitHub rates it Critical, CVSS v4 **9.3** (AV:N / AC:L / AT:N / PR:N / UI:N; VC:H / VI:H / VA:L). That is GitHub's score; no NVD/CVE record is included here, so there is no second scoring to compare against.
- The vulnerable code runs inside the **application's own Convex deployment** — cloud, self-hosted and local deployments are affected identically.

## Attack vector & preconditions
- Network, unauthenticated, no user interaction (per the CVSS v4 metrics above).
- Preconditions, straight from the advisory: (1) app on `@convex-dev/auth` < 0.0.99; (2) a password-based provider in use — the built-in Password provider, **or a custom provider built on `ConvexCredentials` that checks passwords**; (3) attacker knows the target's email or account ID.
- This is online guessing, not a one-shot: the advisory says exploitation "requires a large number of calls to the `auth:signIn` action." Volume is the attacker's cost; the missing control removes the ceiling on it.
- Post-hit impact is the full user context — "read and change everything that the user can" — so chaining is whatever your app lets that account do (admin surfaces, billing, private records). Password reuse/credential stuffing is the obvious amplifier; the advisory itself calls weak or reused passwords the highest-risk case.

## Who is exposed
- npm `@convex-dev/auth` **< 0.0.99** (the v1 line). Patched in **0.0.99**.
- Not affected: Convex Auth v2 (`@convex-dev/auth` 2.0.0+), and apps using **only** OAuth, OIDC, Anonymous, or email/phone OTP sign-in.
- Triage is two questions: what version are you on, and do you have *any* password-checking provider — including custom `ConvexCredentials` code your own team wrote. Custom sign-in surfaces are the ones that drop out of inventories.

## Exploitation status
- No known exploitation: "Convex is not aware of any exploitation of this issue in the wild."
- The material shows **no public PoC, no CISA KEV entry, no ransomware association**. With no CVE ID there is no NVD/KEV record to check yet.
- Vendor's own triage heuristic: an unusual spike in `auth:signIn` call volume is the indicator; its absence suggests it wasn't exploited.

## Vendor / company response
- Fix shipped as `v0.0.99` (release tag referenced; two commits cited: `03d0d72`, `2e0457b`). **The diff is not in the material**, so I can't say which specific path was missed or how the fix enumerates them.
- Timeline worth noting: the advisory was published to `convex/convex-auth` on **Dec 3, 2026** (by the GitHub account `Nicolapps`; no researcher credit appears in the material), but only reached and was reviewed by the GitHub Advisory Database on **Dec 14, 2026**. Teams watching releases had an 11-day head start over teams watching the GHSA feed. The reason for the gap isn't stated.
- Remediation is upgrade + redeploy, "no breaking changes". **No workaround is offered** for teams that can't upgrade immediately.

## Detection
Grounded in the one indicator the advisory names, plus standard practice for this bug class — adapt to your own logging:
- `auth:signIn` call volume for the deployment: current vs. baseline. A sustained spike, especially regular/flat-rate traffic, is the primary signal.
- Per-account failure counts: one email accumulating many failed sign-ins over time, whether or not lockout fired.
- **Success after a long failure streak** on the same account — treat as suspected takeover, not a lucky guess.
- Distributed variant: many distinct sources against a single account. Nothing in the described flaw throttles spread-out guessing.
- After any suspected hit: review what that user could read or change during the session window.
- I'm not publishing field names or a Sigma rule — Convex's log schema isn't in the material, and inventing one would be worse than none.

## Mitigation & patching priority
- **Upgrade to `@convex-dev/auth@0.0.99` and redeploy.** Non-breaking — this is a this-week task, not a change-management project.
- Prioritise: password sign-in + privileged accounts, weak password policy, or sensitive data. Lower urgency: v2-only, or OAuth/OIDC/Anonymous/OTP-only apps (confirm — mixed apps are common).
- Do **not** count your existing lock-after-N-failures setting as a control here; the advisory says guessing continues even when the account is locked.
- Edge/WAF throttling in front of the deployment is not mentioned in the advisory and I can't confirm it would cover these paths — verify, don't assume.

## Researcher's take
- The bug class matters more than this instance: **a control implemented on some paths that check a secret, not all.** Same shape as an auth check added to a new endpoint but not the legacy one, or a lockout enforced in the UI but not the API. Worth grepping your own code for every place a password or credential is verified and asking "is the throttle applied *here too*?"
- Variant hypothesis (unverified): the advisory explicitly puts custom `ConvexCredentials` providers in scope, meaning the library exposes enough surface for teams to write their own credential checks. Any app-level reimplementation of sign-in, password reset or invite acceptance is where the same "throttle missing on this path" mistake would live. The material doesn't say whether reset/invite paths are affected — that's what I'd check in the 0.0.99 diff.
- On real severity: 9.3 is an impact score, not a probability. Unlimited guessing only pays off against weak or reused passwords. But the control meant to make guessing expensive is simply gone, so the only thing between an attacker and a mediocre password is the password — and it fails silently: no error, no lockout, no alert.
- Negative-day note: this is a clean example of release-note-first signal. If you only subscribe to the advisory database, you saw this 11 days late. Subscribe to the release feeds of the auth libraries in your stack, not just GHSA.
