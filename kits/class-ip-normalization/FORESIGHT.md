# Class: IP-address normalization / differential parsing in access-control decisions

## Pattern

Applications use an IP address (or CIDR block) as the **decision key** for
authorization or routing — allow/deny lists, SSRF egress filters, admin-plane
restrictions, rate limiting, geo-IP rules — and then ask a library whether an
attacker-controlled string is "in" the allowed set. The class of bug is that
**different code paths parse the same text differently, and the OS network
stack parses it differently again**. Any of these mismatches flips the
decision:

1. **Non-canonical text forms that matchers accept but constructors reject** —
   leading zeros (`010.000.000.001`), non-decimal octets (`"1e1.0.0.1"`),
   whitespace (`" 10.0.0.1"`), trailing dots (`"10.0.0.1."`), hex IPv6
   (`0x7f.0x0.0x0.0x1`), IPv6 with junk suffixes (`"2001:db8:1::1 any text"`).
   Perl `Net::Netmask` CVE-2021-4483, CVE-2026-157853, CVE-2026-158691 — the
   module's `match`/`findNetblock`/`range2cidrlist` accept text its own
   constructors reject, so range-check-then-use code trusts text that is not
   an IP address (CWE-1286).
2. **Case sensitivity of hex** — uppercase IPv6 (`2001:DB8::1`) reported as
   *outside* a block by `contains()`: deny-rule bypass (CVE-2026-157855).
3. **Address-family confusion** — `contains()` not comparing v4 vs v6, so IPv4
   addresses test as contained in IPv6 blocks and vice versa (CVE-2026-157854).
4. **Mapped/translated forms never normalized** — IPv4-mapped
   (`::ffff:127.0.0.1`) and NAT64 (`64:ff9b::…`) addresses classified as
   "global unicast" because the special-use prefix table lacks the mapped
   range and the embedded IPv4 is never extracted: SSRF guard bypass in the
   JavaScript `ip-address` package, GHSA-2phc-4vqw-jqff / CVE-2026-54272,
   CVSS 6.9 (NVD). On dual-stack hosts mapped addresses route to the IPv4
   stack, so `::ffff:127.0.0.1` == `127.0.0.1` for the socket even though your
   filter thinks they are different worlds.
5. **Table lookup key mismatch** — blocks stored under one key, looked up
   under another: stored IPv6 netblocks reported absent by `checkNetblock()`
   (CVE-2026-158686), so a whole IPv6 deny list silently matches nothing.
6. **Unbounded lookup state** — failed lookups create permanent table entries
   (CVE-2026-158687): memory-exhaustion DoS via many distinct blocks.
7. **Parser disagreement between the filter and the consumer** — the same
   textual IP decoded by a regex in one component and by `inet_aton`/getaddrinfo
   in another; historically the origin of "0177.0.0.1" / hex-IP filter bypasses
   against firewalls and proxies. (General knowledge of the class; specific
   historic CVE ids not re-verified here.)

## Confirmed evidence (this batch)

CPANSec (the Perl ecosystem security group) disclosed two Perl module batches
on oss-security on 2026-12-23/24 — all CVE records below were verified
against NVD/CVE.org during this pass:

- **Net::Netmask, 10 CVEs verified** (oss-security post
  `openwall.com/lists/oss-security/2026/12/24/19`), all fixed in 3.000:
  CVE-2021-4483 (non-decimal octets, also affects <2.0000),
  CVE-2026-157853 (malformed IPv6 accepted by match),
  CVE-2026-157854 (family confusion), CVE-2026-157855 (uppercase IPv6 deny
  bypass), CVE-2026-157856 (IPv6→IPv4 conversion), CVE-2026-158686 (IPv6
  deny list never matches), CVE-2026-158687 (table-growth DoS),
  CVE-2026-158688 (trailing whitespace in blocks), CVE-2026-158689 (trailing
  newline accepted by safe_new/match), CVE-2026-158691 (trailing dots).
  (Two IDs previously listed here — CVE-2026-159640 and CVE-2026-159642 —
  belong to other projects: Dokploy command injection and GO Feature Flag
  relay-proxy authorization. They are not Net::Netmask advisories.)
- **Lemonldap::NG::Portal, 14 CVEs** (post
  `openwall.com/lists/oss-security/2026/12/24/5`), fixed in 2.16.11 /
  2.21.7 / 2.24.0: consent-page skip (CVE-2026-129497), stored HTML injection
  via OIDC dynamic client registration (CVE-2026-129498), **SSRF via URLs
  supplied through OIDC dynamic client registration** (CVE-2026-129499), plus
  11 more in the same batch.
- Same day, Perl ecosystem: JSON::YY stack-exhaustion DoS
  (CVE-2026-130487), URI::Template NFKC-normalization check bypass
  (CVE-2026-158693, fixed 0.25), HTTP::Promise use-after-free on redirect
  cloning (CVE-2026-149924, fixed 0.8.0), and 5 CVEs for
  JSON-Schema-Validate <0.9.3.

## Why more is coming

- IP-as-auth-key is everywhere: allowlists in admin panels, egress controls,
  SSO trusted networks, CI/CD IP restrictions, WAF/geo rules, rate limiters,
  anti-abuse systems. Every one of them is a differential-parsing surface.
- The textual grammar of IP addresses is a compatibility minefield: every
  legacy parser (inet_aton, inet_pton, getaddrinfo, WinSock,各家 language
  stdlibs) accepts a different subset of historical forms. New libraries keep
  rediscovering this.
- IPv6 migration keeps adding equivalences nobody models: `::` compression,
  zone IDs, mapped v4, NAT64, 6to4, Teredo. Each is a way for `filter sees X`
  and `kernel connects to Y`.
- The CPANSec batch shows a structural amplifier: one auditor or CNA sweeps a
  whole ecosystem module at a time and files 13 CVEs at once. The same sweep
  model (bot-assisted, ecosystem-wide) is now applied to npm, PyPI and Ruby
  ecosystems — and the "Open Source Projects Fix 21,000 Issues Reported by
  Anthropic's AI Scanner" item on the beat is the same trend. Expect large
  multi-CVE batches in other ecosystems finding the same parser classes.
- AI-assisted SSRF/allowlist-bypass research is a known specialization
  (see the fetch-mcp advisory above, filed against an MCP server): MCP/tool
  ecosystems that fetch URLs on the user's behalf are a high-volume target
  for exactly this class.

## Variant analysis — what else is likely affected

Confidence legend: **H** = high (same component or direct evidence),
**M** = medium (same design, plausible same flaw), **L** = speculative.

- **H — Any Perl app that range-checks untrusted IPs with Net::Netmask
  <3.000 and then uses the raw string**: SSO portals, firewall-management UIs,
  hosting panels, backup tools. The fix is 3.000 *and* stop passing the
  original string onward (validate-then-use-canonical-form, not
  validate-then-use).
- **H — Anything using JS `ip-address` 10.1.1–10.2.0 for SSRF/SSO decisions**
  (confirmed by CVE-2026-54272); the fix 10.2.1+ or ≥6.7.1. Because this
  library is a dependency of fetchers and auth stacks, the downstream count
  is large (NVD says "large number of downstream packages"; exact count not
  known here).
- **M — Other language IP libraries with hand-rolled prefix tables**: any
  library that classifies "is this loopback/private/link-local" from a
  hand-maintained list of special-use prefixes rather than from range
  containment. The `ip-address` bug was precisely a missing `::ffff:0:0/96`
  table entry; the same table-maintenance error is common in hand-rolled
  `isPrivate()` helpers.
- **M — nginx/HAProxy-style allow/deny config fed by user data** and any
  system where the *decision* uses one parser and the *proxy target* uses
  another (classic request-smuggling-adjacent mismatch).
- **M — OIDC/SAML relying parties that accept dynamic client registration
  metadata (redirect URIs, logout URIs)** — Lemonldap-NG's 14 CVEs show the
  registration metadata is an injection and SSRF vector; other IdPs that take
  client-supplied URLs and later fetch or render them need audit.
- **L — IoT/router management planes** that gate admin access on source IP
  strings from proxy headers (X-Forwarded-For trust) — string-based
  comparisons there routinely mismatch what the backend actually sees.

## Early-warning signs to watch

- CPANSec advisories and their oss-security posts; Metacpan release
  changelogs mentioning "canonical", "normalize", "family", "mapped".
- GitHub Security Advisories (GHSA) for `ip-address`, `ipaddr.js`,
  `netmask`, `IP::Address`, `netaddr`, Python `ipaddress`, Go
  `net/netip`, Ruby `ipaddr` — these four/five are the ecosystem's shared
  parse layers; a GHSA in one is an invitation for the next.
- oss-security threads titled "<Module> for <lang> (N CVEs)" — the batch
  pattern; a burst means an auditor is in the ecosystem, more batches follow.
- ZDI upcoming lists and Full Disclosure for parser-level IP handling in
  firewalls/proxies.
- Release notes that add "validate", "reject non-canonical", "case-insensitive"
  wording to IP handling — silent hardening is a signal bugs existed.

## What a team should do NOW (before your CVE)

1. **Inventory the decision keys**: every place a string/IP/CIDR from an
   untrusted source (headers, request bodies, OIDC metadata, DNS answers) is
   compared against an allow/deny list. Ask: what parser decides, and what
   parser *uses* the value afterward? If they are two parsers, you have this
   class.
2. **Canonicalize once, then decide**: parse to a binary/internal form
   (`inet_pton`, Python `ipaddress`, Go `netip.Addr`) and run every check and
   every downstream use on the canonical form. Never pass the original text
   after a check.
3. **Expand equivalences before matching**: map IPv4-mapped and NAT64 forms to
   their embedded IPv4; reject zone IDs in allowlist checks; require lowercase
   or case-fold hex; reject anything that fails strict parse (no leading
   zeros, no trailing dots, no whitespace, no hex octets).
4. **Fail closed on parse errors**: a value that cannot be canonically parsed
   is *not allowed*, not "not in the list".
5. **Deny-lists on IP are inherently bypass-prone** (multiple forms of the
   same host). Where you control both ends, prefer allowlists + mTLS/signed
   identity over IP; if you must keep IP lists, enforce them at a single
   choke point (one parser, one place) and alert on non-canonical request
   text.
6. **Patch the confirmed ones**: Net::Netmask ≥3.000; ip-address ≥10.2.1 (or
   ≥6.7.1); Lemonldap-NG-Portal ≥2.16.11/2.21.7/2.24.0; plus the same-day
   Perl batch (JSON::YY ≥0.07, URI::Template ≥0.25, HTTP::Promise ≥0.8.0,
   JSON-Schema-Validate ≥0.9.3).
7. **Detect the behaviour**: deploy the Sigma/Suricata/YARA rules in
   `detection/` and run the hunt queries in `hunt.md` against proxy/SSO logs;
   run `check_exposure.py` on hosts and repos.

## Check script

`check_exposure.py` — read-only. Scans directories for (a) known-vulnerable
lockfile pins (Net::Netmask <3.000, ip-address 10.1.1–10.2.0,
Lemonldap::NG::Portal <2.24.0, JSON::YY <0.07, URI::Template <0.25,
HTTP::Promise <0.8.0, JSON-Schema-Validate <0.9.3), (b) source-code patterns
that use raw non-canonical IP strings in allow/deny comparisons, and (c)
local config files with IP allow/deny lists. It changes nothing and opens no
network connections. See README.md for usage and `tests/` for the test
fixtures.
