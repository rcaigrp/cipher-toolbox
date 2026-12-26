<!-- dive, 2026-12-14 08:43 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · GHSA-v5f6-vr9p-5pr6 — Convex Auth v1 phone (SMS) sign-in → unauthenticated account takeover**

**What it is**
An unauthenticated account-takeover bug in the npm package `@convex-dev/auth` (Convex's Auth v1 library) in versions **< 0.0.99**, patched in **0.0.99**. An attacker with no account can sign in as an existing user of an affected app and get full access to that account. A **variant** additionally lets an attacker mark **any** phone number as verified on their *own* account without having access to that number.

- Severity rating on the advisory: **Critical**. The supplied advisory text does not show a CVSS score or vector, so the numerical score and metrics are unknown from this material.
- **No CVE id** is attached to this item in my material. Operationally that matters: CVE-keyed patch SLAs and CVE-only scanner feeds will not surface it. Track GHSA and npm advisories as first-class sources.
- Dates: the advisory page shows **“Published Dec 3, 2026 in convex/convex-auth”** and **“Last updated Dec 14, 2026.”** The captured page also shows lines for “Published to the GitHub Advisory Database” and “Reviewed,” but the capture is partially truncated there and the dates on those two lines are not reliably readable — treat those dates as unconfirmed rather than asserting them. What is firm is that the item reached my feed on **Dec 14, 2026 08:22**.
- The text says **“Nicolapps published to convex/convex-auth Dec 3, 2026.”** It does not establish whether Nicolapps is a person, account, or reporter.
- References: commits `convex/convex-auth@2e0457b` and `convex/convex-auth@a0474d3`, release tag **v0.0.99**. The advisory states the same update also fixes **GHSA-8294-qrgq-r2pw** (contents of that advisory were not in my material).

**Attack vector & preconditions**
- The advisory describes an unauthenticated attacker but does not provide CVSS metrics in the supplied text.
- Two config preconditions must both hold (advisory text):
  1. the deployment runs a vulnerable `< 0.0.99` version of `@convex-dev/auth`, **and**
  2. the app configures a **phone sign-in provider** — a provider with `type: "phone"`, e.g. an SMS one-time-code provider built on Twilio.
- Apps with no phone provider are **not affected**. `@convex-dev/auth` **2.x is not affected** because it does not support phone login methods *yet*.
- **Inference, clearly labelled:** the advisory does not publish the root cause. The variant (self-attesting a phone number as verified) is consistent with a **verification-state / proof-binding confusion** — the application accepts a “phone verified” write from a code path an unauthenticated caller can reach, rather than from a proof bound to a specific pending challenge and user record. That is my reading of the described behaviour, not vendor-stated fact.

**Bug class and where else to look** (my analysis, not from the advisory)
This is the **“unauthenticated challenge/verification endpoint that mutates identity state”** class. The same pattern tends to recur in: email OTP and magic-link verification, invite/token redemption, recovery- and backup-code paths, passkey assertion fallbacks, and any flow where a *verification flag* is written to the user record instead of being emitted as a scoped, single-use, expiring assertion. Two hunts worth running:
1. **Sibling flows in the same library.** If the phone path trusted an unauthenticated verification result, check whether the same trust is extended to other v1 providers. The advisory scopes impact to phone only, but the commit pair (`2e0457b`, `a0474d3`) is worth reading to see whether the fix is phone-scoped or generic — a phone-scoped patch is a variant-hunting invitation.
2. **Downstream logic keyed on “phone is verified”.** In affected apps, anything that treats a verified phone as an authentication factor, an account-linking key, or an SMS recovery channel inherits the consequence: an attacker who plants an arbitrary verified number can poison account linking and password reset. That design flaw survives the patch if you don't change it.

**Who is exposed**
- `@convex-dev/auth` **< 0.0.99** in apps that configure a `type: "phone"` provider. Typical deployments: consumer and mobile-first SaaS on Convex where SMS OTP is the primary or only sign-in method, and apps in regions where phone-only login is normal.
- **Convex cloud (managed) deployments:** covered by a **best-effort, temporary server-side mitigation** rolled out **2026-12-01** for Free/Starter/Professional and **2026-12-02** for Business/Enterprise. It applies the same fix as 0.0.99 at runtime with no redeploy. Convex states it is **not guaranteed to cover every combination**, detects the vulnerable code by pattern-matching released versions “as bundled by the Convex CLI,” and **does not cover modified copies** (e.g. `patch-package`, `pnpm patch`). Updating is “the only way to be sure you are protected.”
- **Self-hosted and local Convex deployments: not protected** by that mitigation. For them the upgrade is the only protection. These are the deployments I would treat as most urgent.

**Exploitation status**
Unknown. Nothing in the supplied material indicates in-the-wild exploitation, a public PoC, or a CISA KEV listing, and I have no independent evidence either way. What is known: the flaw affects unauthenticated account access under the stated conditions, and Convex recommends updating to `@convex-dev/auth@0.0.99` or newer.
