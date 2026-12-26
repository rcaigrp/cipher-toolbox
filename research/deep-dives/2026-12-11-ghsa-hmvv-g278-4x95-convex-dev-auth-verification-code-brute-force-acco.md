<!-- dive, 2026-12-11 16:45 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · GHSA-hmvv-g278-4x95 — `@convex-dev/auth` verification-code brute force → account takeover**

## What it is
An authentication weakness in the npm package `@convex-dev/auth` (Convex's auth component, repo `convex/convex-auth`). In affected configurations, an **unauthenticated** attacker can sign in as another user of the application by brute-forcing email/phone verification codes. Impact per the advisory: **full account takeover** — "the attacker can read and change everything that the user can."

- Severity: **Critical, CVSS v4 base 9.3** — AV:N / AC:L / Attack Requirements: None / PR:N / UI:N; VC:H, VI:H, VA:L; no impact to subsequent systems.
- **No CVE id** in this item, so there is no NVD/CVE.org record to anchor scores, dates or exploitation status against, and NVD-driven scanners won't key on it.
- The root cause and the exact exploitable configuration are **withheld until the 30-day update** ("Details" and "Proof of concept: Withheld until the 30-day update"). The advisory references two commits (`5a14a6d`, `9c8ffa9`) and the `v0.0.98` tag, but the diffs are not in the material, so I can't say what the fix actually changes.

## Attack vector & preconditions
- **Remote, unauthenticated, no user interaction, low complexity** per the CVSS v4 vector — i.e. the attacker needs nothing but the target application and (presumably) knowledge of the victim's email/phone.
- All three of these must hold (advisory's own wording):
  1. App uses `@convex-dev/auth` **>= 0.0.25, < 0.0.97**; and
  2. App uses **email or phone verification codes in any form** — OTP sign-in, or the `verify` or `reset` option of the Password provider; and
  3. **Further, undisclosed conditions on the provider configuration** — "the distinction depends on implementation details that we will publish with the full advisory."
- Explicitly **not affected**: OAuth-only, OIDC-only, Anonymous-only, or Password without `verify`/`reset`; and `@convex-dev/auth` **2.0.0-alpha.1 and later**.
- Blast-radius limit: the vulnerable code runs **inside the target application's own Convex deployment** (cloud, self-hosted and local deployments are affected identically). An attacker can only reach accounts **of the app they are attacking**, not other Convex deployments.
- Chaining: nothing exotic — once you own a user session you inherit that user's entire capability set inside the app (data read/write, and whatever the app lets that user do: admin panels, billing, exports). If any target account is privileged in the app, the ATO is effectively an app-level compromise.

## Who is exposed
- Package: **npm `@convex-dev/auth`**, affected range as listed **>= 0.0.25, < 0.0.98**, patched in **0.0.98**.
- Note an inconsistency in the advisory text: the version table says `< 0.0.98`, the Impact section says `< 0.0.97`, and the prose says "from 0.0.25 up to 0.0.96". Practical resolution: **treat every installable version from 0.0.25 below 0.0.98 as affected** — 0.0.97 exists in the range but "was published without its build output and cannot be installed," so it can't be a stable target anyway.
- Typical deployments: any Convex-based product (Convex cloud, self-hosted, or local dev) that offers **email/phone OTP sign-in, email verification, or password reset via verification codes**. That's a very common pattern, so the exposed population is likely large — but the undisclosed third condition means the *actually* exploitable subset is unknown today.
- The vendor's own stance is telling: *"we recommend that all users update rather than assess their configuration."* Don't try to triage your way out of this — you cannot audit against criteria that haven't been published.

## Exploitation status
- **No known exploitation.** The advisory states: "We are not aware of any exploitation of this issue in the wild."
- **No public PoC yet** — deliberately withheld, to be published with full details **30 days after the advisory**.
- **No KEV / no CVE id** to check against; nothing in the material supports an exploitation-status claim beyond the vendor's statement. Treat "not aware of" as "none observed by the vendor at publication time," not as "not exploited."
- Expect **automated interest after the PoC drops**. The attack is described as brute force, which is cheap to weaponise and to sweep at scale across Convex-hosted apps.
- Vendor-supplied retrospective check: exploitation "produces a large number of calls to the `auth:signIn` action and of failed sign-in attempts. If your deployment's function call volume and sign-in logs show no unusual spike, it was unlikely that it was exploited."

## Vendor / company response
Reasonably good, with one wrinkle.
- Reported by **Nicolapps** to `convex/convex-auth` on **Nov 9, 2026** (repo advisory); the served advisory page shows **Published Nov 9, 2026**, **Published to the GitHub Advisory Database / Reviewed / Last updated Dec 12, 2026**, while the feed stamp on this item is **Dec 11 16:16**. Those dates don't line up cleanly (the DB dates post-date the feed entry) — I'd not rely on the exact database dates until they re-render.
- Coordinated 30-day disclosure with details + PoC withheld — standard.
- Fix: upgrade to **0.0.98** and **redeploy**. Stated as **no breaking changes**.
- Wrinkle worth flagging to your release engineering: **0.0.97 was published without its build output and is not installable**; 0.0.98 carries the same fix. That's a small supply-chain hygiene event — a broken version inside an advisory's affected range stalls triage and can stall patches, because `npm audit`-style tooling will keep reporting you as vulnerable on a version you literally cannot install.

## Detection
The material supports two concrete signals; everything else below is standard practice for this bug class, not vendor guidance.

Vendor-named signals:
- **Call volume on the `auth:signIn` action** — a brute force must generate a large number of calls. Alert on abnormal rate against your baseline, and on any sustained burst.
- **Failed sign-in attempts** — the vendor's own retrospective indicator.

What I'd add as a baseline for short-code OTP abuse (our standard, not from the advisory):
- **Per-target-account attempt concentration**: count verification attempts grouped by the *targeted* identity, not just by source IP. Rotating source IPs is trivial; a single victim being hammered is not. Flag N distinct sources hitting one account, and one source hitting many accounts (the latter is the enumeration/ATO-sweep shape).
- **Verification-completion anomalies**: successful code verifications with an implausibly short attempt-to-success ratio, or success on the first attempt from a source/IP/ASN never seen for that account.
- **Edge/proxy logs** in front of whatever HTTP surface reaches the deployment: high-frequency POSTs to sign-in/verify/reset endpoints from a small IP set. Caveat — the vulnerable code runs inside the Convex deployment, so **whether your WAF or app rate limiter is actually in the path depends on your topology; the material doesn't say, and you must verify where you can throttle at all.**
- Backwards hunt right now: pull function-call volume and sign-in failure history for the last 30–60 days and look for exactly the spike the vendor describes, before the PoC gives attackers a template.

## Mitigation & patching priority
1. **Upgrade to `@convex-dev/auth` >= 0.0.98 and redeploy** — this is P1. "No breaking changes" per the advisory removes the usual objection, and the vendor explicitly recommends updating without assessing configuration. **Redeploying is part of the fix**: the vulnerable code runs in your deployment, so bumping `package.json` without redeploying changes nothing.
2. **Inventory**: grep your fleet for `@convex-dev/auth` in the 0.0.25–0.0.97 range, then split into (a) uses verification codes (OTP sign-in / Password `verify` / `reset`) and (b) OAuth/OIDC/Anonymous-only or Password without verify+reset. Group (a) is your patch queue, ordered by how privileged the accounts are. Don't deprioritise group (b) entirely — the conditions are undisclosed and could shift.
3. **Interim risk reduction while you roll the patch** (label these as ours, not vendor guidance): throttle and alert on sign-in/verify/reset paths, add per-account attempt locks, and — if your app has any out-of-band factor or step-up on privileged accounts — confirm it's enforced, since ATO blast radius is otherwise "everything that user can do."
4. **Set a diary entry for the 30-day PoC release** and re-run detection against the published proof of concept rather than guessing at it.

## Researcher's take
The score is honest for the affected subset: unauthenticated, network, no interaction, full ATO of application users is about as bad as auth bugs get. Two things temper it and one makes it worse than the headline.

Tempering: the vendor says the exploitable set is configuration-dependent and hasn't said which configurations, so a meaningful fraction of exposed apps are probably *not* exploitable. Aggravating: the security of the flow depends on **how the developer configured the library**, and that determination is unpublished. That's a design smell in its own right — security-critical behaviour gated behind user configuration, with unknown-safe defaults — and it's exactly why the vendor says "update, don't assess." A config-dependent auth control means you can't defend it by reading your own code.

Bug class, for variant work: **verification-code handling** — insufficient or absent attempt limiting, codes not invalidated after a failed attempt, code not bound to the specific attempted identity, and branching logic where some provider configurations skip one of those checks. Places I'd look next, none of it confirmed:
- Every other token/code path in the same package: magic links, password-reset tokens, session token entropy and lifetime. Same author, same design decisions.
- The **2.0.0-alpha** line, which the advisory says is not affected — alphas diverge, and "not affected" here may mean "the vulnerable path was rewritten," which is worth diffing rather than assuming.
- Adjacent `@convex-dev/*` components and the shipped Convex examples/templates: if any of them enable OTP or password verify/reset by default, developers copied that pattern into production without reading the security notes.
- Other frameworks that hand-roll OTP. This is a perennial class, and the recurring failure mode is counting attempts per IP instead of per account, or per session instead of per code.

What to prepare now: patch to 0.0.98 and redeploy on everything that uses verification codes; stand up per-account (not per-IP) brute-force alerting on sign-in and reset flows — that detection pays off long after this specific CVE is forgotten; run the vendor's own retrospective spike check before the PoC drops; and diary the 30-day disclosure so your detections get rewritten against a real PoC instead of speculation.
