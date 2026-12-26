# Foresight — the mTLS trust-boundary class: peer-identity checks decided by the wrong code

Date: 2026-12-26. Every claim below is marked **[confirmed]** (primary source read during
this session) or **[inference]** (my variant analysis — confidence stated).

## 1. The pattern

A peer-identity check (mTLS: "is this client who it claims to be?") is enforced by code that
does **not** actually decide the outcome. The handshake completes; the authentication gate is
decorative. Four recurring shapes, all real:

1. **Callback contract inversion (advisory #1).** The TLS library calls an application verify
   callback and treats its return value as advisory ("continue anyway?"), while the *application*
   assumes its callback is the decision point. Every request that never reaches the app's
   post-handshake check authenticates on the library's optimistic default.
2. **Trust decision from peer-supplied input (advisory #2/#3).** The client's own certificate
   message becomes the trust anchor (a CA cert presented by the client trusted as a CA), or the
   server's own CA bundle is treated as "peer verified" because a verification function ran on
   it. Both are the classic bug class: **taking policy input from the wrong side of the wire.**
3. **Verification result not bound to the connection (policy-cache / state bugs).** Verified
   trust state (CA store, chain result, "already validated" flag) cached per-handle or per-config
   and reused — or mutated between initial and resumed handshakes — so a connection authenticates
   under a policy that was never applied to *this* peer.
4. **Checks silently skipped on an edge condition.** An empty revocation list, a missing
   intermediate, an IP-literal hostname, a policy flag whose documented effect isn't
   implemented — verification runs, returns success, and did nothing.

Why the class persists:
- The vulnerable line looks *identical* to the fixed one. Reviewers see `X509_verify_cert()`
  called and a verify callback registered, and move on.
- Vendors now fix silently. wolfSSL states in writing: *"We do not retroactively issue CVEs once
  fixes are public"* and refuses CVEs for anything already fixed on master (#23153, #23141)
  **[confirmed — oss-security thread below]**. The class increasingly ships **with no CVE and no
  scanner-visible marker**, so CVE-matching scanners have nothing to match.
- The bug lives in the TLS library or its embedder, not the app — so an org can patch its app
  every week and still be exposed by its libssl/libressl/wolfSSL/GnuTLS version.

## 2. What is confirmed (primary sources read this session)

- **oss-security, 2026-12-24 21:47 PST (openwall.com/lists/oss-security/2026/12/25/3)** —
  Abhinav Agarwal, "wolfSSL <= 5.9.4: client certificate authentication bypasses and
  out-of-bounds writes fixed without CVE":
  - **(A) Client-presented CA cert stays trusted.** CVSS 9.1 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N),
    researcher-proposed. wolfSSL 4.2.0–5.9.4, fixed in 5.9.6 (PR #11110). nginx's verify callback
    always returns 1 and nginx checks the result after the handshake, so a rejected client passes
    on the very next request. Reproduces through wolfSSL's FIPS Ready wrappers.
  - **(B) "Peer verified" flag true whenever the server holds a CA bundle.** CVSS 9.1 (same
    vector). wolfSSL 5.6.0–5.9.4, fixed in 5.9.6 (PR #11110).
  - **(C) Reused session skips all client-cert verification when client auth is enabled
    (client-side).** CVSS 6.5 (AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N). wolfSSL 5.0.0–5.9.4, fixed in
    5.9.6 (PR #11107). Reproduces through the FIPS Ready module with
    `SP_NO_INVALID_CONTINUE`.
  - Plus out-of-bounds writes also fixed without CVE (details withheld by the reporter for
    unreleased fixes; fix committed 2026-10-23, after all three validations).
- Secondary coverage (same claims, less detail): thehackernews.com "Researcher Finds 3 wolfSSL
  Client Certificate Bypasses, All Patched With No CVEs to Track"; rescana.com
  "wolfSSL Client Certificate Authentication Bypasses Fixed Without CVEs: Upgrade to 5.9.6 Now"
  (2026-12-25). I read both; they match the thread. **[confirmed]**
- **CVE-2026-5263** **[confirmed via NVD]**: wolfSSL nameConstraints parsed but not enforced in
  chain verification (wolfcrypt/src/asn.c); CVSS 7.0, published 2026-04-09. Same library,
  same "constraint checked on paper only" flavor — evidence the *class* is live in wolfSSL, not
  a one-off audit result.
- Same-class CVEs in *other* stacks, all verified with the cve tool / NVD:
  - **CVE-2025-14819** (libcurl, CVSS 5.3): reused easy/multi handles could reuse a cached CA
    store with `CURLSSLOPT_NO_PARTIALCHAIN` reversed — shape #3.
  - **CVE-2025-4947** (libcurl, CVSS 6.5): certificate verification skipped for QUIC to IP
    literals — shape #4.
  - **CVE-2023-0286** (OpenSSL): X.400 GeneralName parsing — identity fields the verifier
    misreads.
  - **CVE-2023-0466** (OpenSSL): `X509_VERIFY_PARAM_add0_policy()` documented to enable the
    policy check but did not — shape #4, and literally "the check existed, the flag did nothing".
  - **CVE-2025-68121** (Go crypto/tls, via GO OSV): during session resumption, `ClientCAs`/
    `RootCAs` mutated on the Config between handshakes → resumed handshake succeeds when it
    should fail — shape #3, verbatim.
  - **CVE-2014-2904** (Pomerium, CVSS 9.8): mTLS identity headers trusted without verifying the
    client certificate — the application-side version of "trust input from the wrong side".
- From the beat material **[confirmed present, not independently verified]**: "Hackers Exploit
  Two Quantum CatDV Zero-Days to Create Admin Accounts and Write Files" and "CISA Orders Urgent
  Fixes for Two Quantum CatDV Zero-Days" — an actively-exploited appliance case in the same
  window; and the standing pattern from my own earlier kits of verification-callback misbinding.

## 3. Variant analysis — where the same design probably lives next

Confidence: **high** for the shapes, **medium/low** for specific products (I did not test them;
these are places the same code pattern is structurally likely).

- **nginx with non-OpenSSL TLS** — high structural likelihood. The wolfSSL advisory (A) exists
  *because* nginx's callback always returns 1 and post-checks the result. Any embedder doing
  "library calls callback, I re-check after handshake" inherits shape #1 with every other
  library. Same pattern in: nginx+BoringSSL embedders, HAProxy with custom verify callbacks,
  Envoy's SDS/verify-cert plumbing, and every Go/Rust service registering a custom
  `VerifyPeerCertificate`/verifier that returns early.
- **API gateways and service meshes** (Envoy/Istio/Contour/Traefik, Kong, Apigee self-hosted,
  NGINX Plus/F5 NGINX, Citrix, F5 BIG-IP APM) — **[medium]**. These terminate mTLS for other
  systems and commonly ship their own TLS builds; a library bug (A)/(B) becomes an auth bypass
  for *everything behind the mesh*, and the mesh config (`verify_client_cert`, CA bundles) is
  exactly the "server holds CA bundle" precondition of (B).
- **VPN / zero-trust access products with certificate auth** (OpenVPN with `--client-cert-not-required`
  variants, strongSwan, WireGuard-plus-cert frontends, ZTNA agents) — **[medium]**. Shape #3
  (session resumption skipping re-auth) is a known VPN-family bug; resumption is enabled for
  performance in exactly these products.
- **FIPS-validated modules** — high impact, medium likelihood of being hit: the wolfSSL bypasses
  reproduce *through the FIPS Ready wrappers*. Teams that "are covered" because FIPS mode is on
  are covered by the same buggy code. Inventory question: which validated modules run the 4.2.0–
  5.9.4 wolfSSL line?
- **Embedded TLS stacks in appliances/printers/OT/medical** (mbedTLS, GnuTLS, axTLS derivatives)
  — **[medium]**. Same callback-advisory pattern, slowest patch cadence, often no CVE process at
  all. The wolfSSL "no retroactive CVEs" policy is the template other small vendors will follow.
- **Any stack that caches "verified" state per handle/connection** — libcurl was hit twice
  (CVE-2025-14819, CVE-2025-4947). Expect more in HTTP clients with connection pools (Java
  HttpClient, Node undici/agent pools, .NET SocketsHttpHandler). Shape #3 fires when pool reuse
  crosses a policy change or a session ticket.
- **The no-CVE channel itself**: wolfSSL's written policy means the *next* wolfSSL cert bug will
  also arrive as a mailing-list post or a PR diff. More broadly, vendors learning that
  "fixed on master ⇒ no CVE" will fix quietly. Your negative-day pipeline must watch PRs and
  release notes, not CVE feeds.

## 4. Early-warning signs to watch (before a CVE, if there ever is one)

1. **oss-security and the wolfSSL/OpenSSL/GnuTLS/mbedTLS git logs**: commits touching
   `verify` callbacks, `WOLFSSL_X509_VERIFY_PARAM`, `check_peer` functions, session-resumption
   re-check paths. The wolfSSL fixes here were PRs #11110/#11107 — watch wolfSSL PRs directly.
2. **Release notes with verbs like "fix handling of client certificates", "correct session
   resumption behavior", "harden certificate validation"** — silent-fix wording, no CVE.
3. **Agarwal-style reporters**: one researcher, public fix, "fixed without CVE" framing, and
   "withhold details until release" negotiations — the post follows the release by weeks.
4. **FIPS module revalidation announcements** that quietly bump crypto library versions.
5. **nginx/HAProxy/Envoy changelogs** mentioning TLS-library updates for security.
6. Watch for the same three bug shapes being re-reported against other libraries — when one
   stack gets an audit, the identical code in the next stack goes next.

## 5. What a team should do NOW (before/without a CVE)

**Patch and restart (the only real fix for (A)/(B)/(C)):**
- wolfSSL: upgrade to **5.9.6**, rebuild every app linking it, restart every service. 5.9.4 fixes
  two of three; only 5.9.6 fixes all.
- Inventory question #1: *which products embed wolfSSL, mbedTLS, or a private TLS fork?* Ask
  vendors for the TLS library and version, not the product version. FIPS-validated modules count.

**Make the gate real at the layer you control (defense in depth against shape #1/#2):**
- Do not let "handshake completed" be the authorization decision. Enforce identity at the app/
  gateway layer: map the client cert to an identity claim, and **deny by default** if the cert is
  absent, unverified, or not mapped. In nginx: `ssl_verify_client on` **plus** `ssl_verify_depth`,
  **plus** an explicit check of `$ssl_client_verify` / `$ssl_client_fingerprint` in every vhost
  that authorizes — do not rely on the post-handshake error page alone (that is exactly the
  path bug (A) rides).
- Never accept identity headers (`X-SSL-Client-*`, `ssl-client-cert`, mTLS-forwarded identity)
  from a proxy unless the proxy is on a network the client cannot reach and strips/overwrites
  them — the Pomerium CVE-2014-2904 shape, and it lives on in every "auth at the ingress, trust
  at the app" design.
- Pin the CA you actually trust: use an explicit client-CA file (`ssl_client_certificate` in
  nginx / `ClientCAs`), never trust-on-first-use, and alert if a presented chain contains a CA
  that is not your configured client CA (that is bug (A)'s precondition).

**Kill the resumption shortcut (shape #3) until patched:**
- Disable TLS session resumption / 0-RTT on services where client cert auth is the access
  control (`ssl_session_tickets off`, no session cache, Go: don't reuse a Config across policy
  changes; Envoy: session resumption off on mTLS listeners). Performance cost is real but small;
  the bypass is not.

**Monitor for the behavior, not the CVE (this is what the kit's detections do):**
- Log-and-alert on: client auth required + handshake completes with **no client cert presented**
  (or with a cert whose verification result is failure/success-ambiguity); same client IP/key
  alternating accepted/rejected across requests (bug (A) shows up as *pass on the next request*);
  session resumptions that skip the client-cert check (cert present in first handshake, absent in
  resumed one).
- Suricata rule + Sigma rules + hunt queries in `detections/`.

**Scanner reality:**
- CVE-matching scanners cannot see these bugs (no CVE IDs). Track by *library version*: an
  SBOM/inventory query "do we ship wolfSSL < 5.9.6 anywhere, including inside appliances and
  FIPS modules?" is the only control that works. `scripts/check_mtls_exposure.sh` answers exactly that on one host).
