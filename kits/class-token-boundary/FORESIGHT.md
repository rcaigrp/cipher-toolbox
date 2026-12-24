# Foresight — the identity/token boundary class

**Pattern:** products build identity, scope, session or authorization decisions by
*concatenating structured data with structural characters* (delimiters like `:`, `|`,
`&`, `=`, `;`; URL/path normalization; quoting), and a *different consumer re-parses
the result* under different rules. When any embedded component is caller-controlled
and not escaped/encoded, two different principals collapse into one parsed identity
(cross-tenant leak, account takeover), or a policy written in one format is
re-interpreted by a consumer that normalizes differently (authorization bypass).

Two recurring sub-shapes:

1. **Delimiter-join identity/scope construction.** Key strings like
   `user_id + "&" + agent_id + "=" + run_id` used as cache/session/scope keys.
   Confirmed real-world instance: **CVE-2026-116575** (mem0, published 2026-10-26,
   CVSS 6.3 MEDIUM, CWE-200/863, verified in NVD): `_build_session_scope()` and
   `Memory.buildSessionScope()` joined caller-controlled `user_id`/`agent_id`/`run_id`
   with unescaped `&` and `=`, so distinct tenant tuples produced the same
   `session_scope` key → cross-tenant conversation disclosure and history
   eviction/interleaving. Fixed in Python SDK 2.0.18 / TypeScript SDK 3.1.6.
   Feed material on this beat also lists Apache CXF "OAuth2 identity confusion in the
   encrypting data providers due to unescaped token serialization"
   (listed as CVE-2026-145151 in the feed; **not found in NVD/CVE.org when checked
   2026-12-12 — treat the id as unconfirmed**, but the described flaw shape is the
   same class) and Apache StreamPipes "OAuth login does not check for conflicts with
   existing accounts" (feed-listed CVE-2026-102482) — the same account-boundary
   confusion in a different product.

2. **Trust-decision normalization mismatch.** A security policy (path rule, URL
   filter, regex, host/origin check, allow list) is written in one format and
   evaluated by a consumer that decodes, normalizes or anchors it differently.
   Feed-listed examples this week: CircleCI MCP Server "Remote transport serves to
   unauthenticated non-browser clients … (Host/Origin bypass)" (feed-listed
   CVE-2026-95858), Apache Velocity "SecureUberspector lets templates read system
   properties" (feed-listed CVE-2026-136121), the Wave of Apache StreamPipes missing
   authorization advisories (feed-listed; several without object-level checks), and
   NemesIIS exploitation of ASP.NET machine-key theft where the *key material* — the
   trust root of serialized identity — leaks (reported in the feed as active
   exploitation; unverified by us).

## Why more of this is coming

- Identity is being re-composed constantly at boundaries: multi-tenant SaaS, agent
  frameworks (mem0-style memory/scope), OAuth/OIDC state and scope parameters, MCP
  servers bridging browser and non-browser clients, API gateways normalizing paths.
  Every new integration point is a place where two parsers meet.
- AI-agent infrastructure multiplies the attack surface: agent frameworks store and
  key conversation/memory data by composite identifiers built from caller-supplied
  fields. mem0's advisory shows the exact bug class now has a CVE; every framework
  with the same `_build_*_scope()` / cache-key pattern is a candidate.
- Feeds this week show the fix-then-bypass treadmill: CXF has at least four
  feed-listed advisories across SAML, OAuth2, JMS and WSDL codegen — a product with
  repeated boundary flaws in *different* subsystems signals the whole design, not one
  patch, is wrong. Expect variants in the same and sibling products.

## Variant analysis — where else to look (confidence levels)

- **High confidence:** any multi-tenant system that keys cache/session/memory/queue
  entries by a concatenated string of tenant/user/agent identifiers without an
  encoding step. Look for: cache key builders, Redis/Memcached key conventions,
  `String.join` / f-string / `+` building of scope strings, S3 key prefixes per tenant.
- **High confidence:** OAuth/OIDC implementations that parse `state`, `scope`, or
  token payloads with a second parser after concatenation or unescaped serialization
  (CXF OAuth2 feed item; convex-dev/auth "verification-code brute force" feed item
  shows the account-binding sibling).
- **Medium confidence:** every MCP/tool server that decides trust from request
  headers (Host, Origin) or URL shape rather than verified credentials — the CircleCI
  MCP feed item is one instance of a very common design (MCP ecosystem was young and
  grew fast).
- **Medium confidence:** gateway/proxy rule sets (nginx `location ~`, Apache
  `<Location>` vs `<LocationMatch>`, WAF regexes) evaluated by a backend that
  normalizes differently — the classic `..;`/`;`/`%2f` family.
- **Lower confidence (flagged):** ASP.NET machine-key style trust roots — key theft
  (NemesIIS) turns any boundary bug into persistent access; watch key rotation
  guidance.

## Early-warning signs to watch

- Vendor advisories mentioning "identity confusion", "scope collision",
  "session_scope", "token serialization", "Host/Origin bypass" (exact words from this
  week's feed).
- oss-security / Full Disclosure posts showing `f"{a}:{b}:{c}"`-style scope builders
  in agent-memory, queue and cache libraries.
- Release notes with *silent* fixes: "escape delimiter in scope keys", "reject
  conflicting account emails", "require auth on all transports".
- ZDI upcoming entries for virtualization/serialization components where identity
  objects are re-parsed (this week's feed already lists ZDI-CAN-36928/36919 VMware,
  several NVIDIA ZDI-CANs, and ZDI-26-1267 7-Zip — different classes, but the ZDI
  pipeline is where boundary bugs surface first).
- Bug-bounty payout patterns: the feed notes AI-assisted hunting pushed GitHub bug
  bounty payouts near $1M — expect boundary/normalization findings to dominate.

## What a team should do NOW (before the next CVE)

1. **Inventory composite identity keys.** Ask every service team: "what strings do
   you use as cache/session/scope/queue keys, and can any component come from a
   caller?" Then check whether components are escaped or encoded (or keys are
   structured — lists, protobuf, tuples — not delimited strings).
2. **Escape or structure, don't just filter.** Replace delimiter-join with
   length-prefixed or structured keys; if you must use delimiters, percent-encode or
   base64 every component. (mem0's fix did exactly this in SDK 2.0.18/3.1.6.)
3. **One parser, one normalization.** Where a policy is written in one format and
   read by another (proxy rules → backend routes), make the backend re-validate with
   the *same* normalization library; reject ambiguous/encoded sequences rather than
   guessing.
4. **Deny-by-default at every boundary hop.** The StreamPipes feed cluster is
   entirely *missing* authorization checks per endpoint; audit that every REST/adapter
   endpoint independently checks privilege and object-level access, never trusting an
   upstream gateway decision.
5. **Rotate trust roots and monitor for theft.** For ASP.NET machine keys / JWT
   signing keys / cookie secrets: treat key files in source control, backups or
   error pages as critical; rotate on any suspected host compromise (NemesIIS shows
   attackers hunt exactly these).
6. **Deploy the detections in this kit** (Sigma for session/scope key anomalies,
   Suricata for delimiter injection into `state`/`scope`/identity params, the
   cross-principal hunt query) — they catch the *behaviour*, not one CVE.

## Files

- `check_exposure.py` — read-only scanner for delimiter-join smells and
  policy-normalization shapes in local code/config.
- `detections/` — Sigma, Suricata, YARA, hunt query.
- `tests/` — samples and pytest suite (5 tests) + loopback dry-run of rule shapes.