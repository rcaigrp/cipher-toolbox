# Class: compression-oracle secret leakage (BREACH / CRIME) from stable per-session secrets

## Pattern

An application puts a **secret whose value does not change during a session**
into a response, and that response is **compressed by a compression middleware
that also sees attacker-controlled data** (reflected input, a form field, a
query parameter, a URL path). Compression is redundancy-based: when a chosen
byte sequence already appeared earlier in the buffer, the deflate window
matches it and the compressed output gets shorter. An attacker who can

1. make the server render a response that contains both the secret and
   attacker-chosen text, and
2. read the **compressed** response length (Content-Length, or a length the
   app/browser can observe)

measures, byte by byte, whether a guess appears in the secret. That is the
BREACH / CRIME observable-response-discrepancy class. Two requirements are
the whole story, and both are ordinary framework behaviour, not exotic bugs:

- **stable secret** — a CSRF token, session id, API token, `__Host-` cookie
  value, or "is this an admin?" flag that is generated once and cached.
- **shared compression context** — a gzip/br/brotli middleware in front of a
  response that mixes secret + attacker input.

Nothing in the app is "broken" in the usual sense. The CSRF protection works,
TLS works, gzip works. The leak is in the composition, which is why this class
is invisible to most SAST and to per-feature review.

## Confirmed anchors (verified in NVD / oss-security, not from memory)

| CVE | Component | Fixed in | Verified |
|---|---|---|---|
| CVE-2026-15747 | Mojolicious (`_csrf_token` cached per session, `_csrf_field`) 4.59 – 9.47 | 9.48 | NVD record, published 2026-07-14, CVSS 9.1 CRITICAL (NVD-assigned), CWE-204 + CWE-352; oss-security 2026/07/14/16 (CPAN Security Group). CVE-2026-77568 is a **rejected duplicate** of it. |
| CVE-2026-160301 | Catalyst::Plugin::CSRFToken (`csrf_token` one token per session + form id, returned identically on every call) 1.001 – 1.099 | 1.100 | NVD record, published 2026-12-26, no CVSS score assigned yet, CWE-204 + CWE-352; oss-security 2026/12/26/5 |

Both were found and published by the **CPAN Security Group** (CPANSec), and
both have the *same* one-sentence mechanism. That repetition is the signal:
CPANSec is auditing framework session/CSRF layers one by one, and Mojolicious
and Catalyst are not the only Perl web stacks with cached tokens.

Related composition bug in the same "compression + attacker-controlled
content" family (different mechanism, same component class): CVE-2026-147192
`YAML::Tiny` < 1.77 and CVE-2026-148636 `CPAN::Meta::YAML` < 0.021 — quadratic
time loading a long run of whitespace (oss-security 2026/12/09). Compression
DoS (`libdeflate`-style "zip bomb" parsers) is the same composition problem
read from the availability side.

## Why more of this is coming

1. **The audit is systematic, not opportunistic.** A group publishing 13-CVE
   batches for `Net::Netmask`, 20 for `CGI`, 14 for `Lemonldap::NG::Portal`,
   11 for `Email::MIME`, 7 for `ClearPress`, 4 for `MIME::Lite` (oss-security
   index for 2026-10/11/12) works down a distribution list. Every Perl web
   framework and every session/token library in CPAN is still on that list.
2. **The fix is behavioural, so it lands as a CVE.** The patches are not code
   fixes to a broken algorithm; they change *when a secret is regenerated* or
   *stop the token from being observable*. That shape of change always gets a
   CVE and an advisory, and always makes downstream apps look vulnerable.
3. **The composition is invisible.** Nothing declares "these two features
   interact". A team that greps for `eval`, `pickle.load` or `exec` finds
   nothing here.
4. **Defences were abandoned, not fixed.** BREACH was published in 2013; the
   practical fixes (random per-response padding/nonce, disabling compression
   on secret-bearing responses, TLS-level `TLS-BREACH`) were largely dropped as
   impractical, and modern stacks default to compression on. Browsers and
   middleboxes still expose compressed-length signals.
5. **Compression is moving closer to the app.** Brotli/zstd at the app layer,
   CDN edge compression of dynamic responses, and server-side render helpers
   that gzip strings in code all put attacker input and secrets in one
   compression context.

## Variant analysis — where the same design probably lives

Confidence reflects how close the shape is to the two confirmed anchors.

**High confidence (same design, unverified — I did not test these):**
- Any framework whose CSRF helper caches a token per session and embeds it in
  a rendered form: Django (`CsrfViewMiddleware`, per-request rotated token),
  Rails (`form_authenticity_token`, per-session masked token), Spring
  Security (`XSRF-TOKEN` cookie + `X-XSRF-TOKEN`), Laravel, Express
  (`csurf`-style double-submit cookies), NestJS, ASP.NET Core
  (`AntiforgeryToken`, per-request), Phoenix (`_csrf_token`), FastAPI/Starlette
  integrations. Same "one value, many renders" property; whether it is
  exploitable depends on the padding behaviour of each implementation, which is
  why I mark it *needs checking*, not *broken*.
- Perl web stacks beyond the two audited: Dancer2, Mojolicious' siblings in
  the `Catalyst::X`/`Plack::Middleware` ecosystem, any Plack middleware that
  sets a cookie and gzips the body.
- Double-submit-cookie patterns generally (`csrf_token` cookie mirrored into
  the body): the cookie value is the stable secret, and the body is attacker-
  reachable via the form field.

**Medium confidence:**
- Reverse proxies / app servers with gzip filters enabled on dynamic
  locations: nginx `gzip on` (default includes `text/html`), Apache
  `mod_deflate`, HAProxy `compression`, Traefik `compress: true` (default in
  many configs), Envoy/ISTIO `GzipFilter`, Caddy `encode`. These are the
  *compression-context half* of the class; they turn a stable secret in any
  app into a BREACH target.
- Session identifiers returned in a body or a header alongside reflected
  input (`Set-Cookie` on a compressed response, a login page echoing the
  username, an "account created" page echoing the user id).
- Internal admin panels: the same pattern with a `session=...` hidden field or
  an API key echoed into a setup wizard page.

**Lower confidence / needs evidence I do not have:**
- Anything where the secret is regenerated per response or masked with a
  per-use random salt (Rails' masked token, Django's rotated token) — the
  padding property is the mitigation and it is implementation-specific. I have
  not read those implementations here, so I am not calling them safe or unsafe.

## Early-warning signs to watch

- **CPANSec / oss-security batch posts** for web framework or session
  distributions (`Subject: <Dist> for Perl (N CVEs)`), especially ones whose
  description contains "stable", "caches one token", "same value on every
  call", "compression oracle", "BREACH". Subscribe to
  `oss-security@lists.openwall.com` and the CPAN `cve-announce` list; grep your
  archive for `BREACH`.
- **Silent fixes in release notes**: a changelog line like "regenerate CSRF
  token per request", "add random padding", "disable compression on responses
  containing tokens", "rotate token on render" with no CVE attached. Those are
  pre-disclosure signals for the *next* distribution.
- **A duplicate/rejected CVE pointing at an existing one** (as
  CVE-2026-77568 → CVE-2026-15747) means multiple reporters hit the same
  code path in different projects — usually a sign the pattern is broader.
- **Distro security trackers** (Debian/Ubuntu FTBFS + security-tracker,
  Alpine, Fedora bodhi) flagging `perl-libwww`, `perl-mojo`, `perl-catalyst*`,
  `perl-cgi` with "observable response discrepancy" wording before an upstream
  advisory.
- **ZDI / vendor advisories** describing "information disclosure via compressed
  response" or "observable response discrepancy" (CWE-204) in an appliance's
  web UI. Appliance UIs are where a stable token plus gzip plus reflected
  username shows up most often.
- **Talks/CVE-writeups reviving BREACH/CRIME**, and any browser or CDN change
  that alters how compressed-length is observable.

## What a team should do NOW (before the next CVE)

**Decide which responses may be compressed.**
Inventory every route that returns a secret or a token: login pages, password
reset, CSRF-bearing forms, admin panels, API key pages, any response with
`Set-Cookie`. Then make an explicit rule: either those responses are not
compressed, or the secret is not stable.

**Make the secret unstable (the durable fix).**
- Regenerate the CSRF/anti-forgery token per request, or mask it with a fresh
  random value per render so the same logical token never appears twice.
- Never place a long-lived secret (session id, API token, reset link) in a
  response body that can echo attacker-controlled input.
- Prefer `SameSite=Strict/Lax` + a per-request token over relying on
  origin-checking of a cacheable token.

**Add per-response randomness before compression.** Random padding/nonce
inserted into the response body (or a random prefix per connection/secret
rotation, per the 2013 BREACH mitigations) breaks the attacker's ability to
guess, at the cost of bytes. Apply it only to secret-bearing responses.

**Do not compress untrusted-input-echoing responses at the proxy.** Concretely:
- nginx: `gzip_off` (or a separate location that excludes it) for
  `/login`, `/password-reset`, `/admin`, and any route echoing user input.
- Apache: `SetEnv no-gzip 1` on those locations.
- HAProxy/Traefik/Envoy/Caddy: remove those routes from the compress matcher
  rather than compressing everything.

**Rate-limit and monitor the oracle, not just the login.** BREACH needs many
requests with varying attacker input and stable response lengths. Alert on:
one session/IP producing high-rate GETs to the same secret-bearing route with
different parameter values; response `Content-Length` clustering into a small
set of values; long query strings on form routes; `Accept-Encoding: gzip,
brdeflate` plus repeated near-identical requests. `detection/breach-oracle.yml`
(Sigma) and `detection/breach-oracle.rules` (Suricata) encode this.

**Hunt for the composition in code** (this is where a class-wide tool earns
its keep): grep for token/session/API-key assignments that are also written
into a rendered template, next to a compression enable. See `hunt.md`.

**Inventory questions to ask now:**
1. Which of our services return a CSRF token, session id, or API key in a
   response body or a cookie *and* compress that response?
2. Is that token regenerated per request or cached per session? (Read the
   helper, do not assume the framework's default changed.)
3. Does any response echo attacker-controlled input (query, form field, path,
   `Referer`, `X-Forwarded-For`) into the same compressed buffer as a secret?
4. Which proxies/CDNs/edge functions compress our dynamic responses, and can
   we exempt specific routes?
5. Do we log response `Content-Length` per route, so we could detect a length
   oracle after the fact?
6. Which of our dependencies are Perl/CPAN, PHP, Ruby, Python or Node web
   frameworks that ship a session/CSRF layer we have not audited for stable
   secrets?

## Out of scope / unknown

- I have **no evidence of in-the-wild exploitation** of either CVE. Neither is
  in CISA KEV per the NVD records I read (`known_exploited: false`,
  `kev_added: ""`).
- No CVSS for CVE-2026-160301 yet; the 9.1 for CVE-2026-15747 is NVD-assigned.
- I have not verified which other frameworks are actually exploitable — that
  needs reading each implementation's padding/rotation behaviour.
- The kit's checks are static config/dependency checks plus detection rules.
  They cannot prove a BREACH oracle exists; they find the preconditions.