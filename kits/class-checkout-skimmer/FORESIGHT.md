# FORESIGHT — the checkout-skimmer class (Magecart / formjacking supply chain)

**Pattern:** attackers don't break the e-commerce platform — they compromise a
*third-party script that the page already trusts* (tag manager, tag vendor,
CDN, chat widget, analytics) and use it to read or exfiltrate payment data
from checkout pages. The trust relationship, not a software bug, is the
vulnerability. Every site that loads third-party JS on a page that touches
card fields is exposed to this class, regardless of platform.

## Why this is live right now (confirmed, from the material + Sansec primary source)

- **QuickFetch campaign, active now** (Sansec, published 2026-12-22,
  sansec.io/research/quickfetch-supply-chain-attacks): group has placed card
  skimmers on webshops **since at least June 2026**, moved to **supply-chain
  attacks in October 2026**, and to large retailers/ticket sellers in
  **December 2026**. On **Dec 21** attackers changed a script running on
  **Barnes & Noble's** site; on **Dec 22** Sansec found a card skimmer on
  **DigiCert's** shopping cart. Earlier victims reported in the same research:
  Fandango, Gap, Lowe's, Spectrum. The group changed servers and targets
  several times but **kept the same RSA key to encrypt stolen cards** — a
  durable pivot point for defenders.
- This beat also carried: *"Hackers test bank accounts after cyberattack on
  French accounting software firm"* and *"Attacker Uses AI to Hijack Five
  Gaming and Software Download Sites to Spread Windows Malware"* — same
  lesson: compromise a trusted channel, then scale through it.
- Historical context for the class (all confirmed via NVD in this session):
  - **CVE-2026-45247** — Mirasvit Full Page Cache Warmer for Magento 2 < 1.11.12,
    PHP object injection → unauthenticated RCE via the CacheWarmer cookie.
    CVSS 9.3, **CISA KEV since 2026-06-03**. Magento third-party extensions
    are a recurring initial-access vector for skimmer crews.
  - **CVE-2026-75650** — Adobe Commerce (Magento) template-engine injection →
    arbitrary code execution. CVSS 10.0, **KEV since 2026-09-08**.
  - **CVE-2024-20720** — Progressive Web Application Payments for Magento:
    sensitive information disclosure, CVSS 6.5. (Payment-module data exposure
    on the same platform.)
- Design-mistake relatives: the same "trusted third-party code runs in your
  payment context" pattern covers **Chrome extension → checkout injection**
  attacks, **compromised support-chat widgets**, **A/B-testing SDKs**,
  **consent-management platforms**, and **CI-injected npm packages** that end
  up bundled into checkout JS.

## Variant analysis — where else this pattern lives (confidence noted)

| Exposure | Why it's the same class | Confidence |
|---|---|---|
| Any GTM/GA container on checkout pages | Container edits = arbitrary JS on every page; QuickFetch used exactly this on B&N | High (confirmed vector) |
| Magento/Adobe Commerce extension ecosystem | KEV-listed RCEs in third-party modules give attackers server-side code exec to plant skimmers | High (KEV records) |
| Ticketing / event sites (Fandango-class) | Peak-traffic windows + card fields + thin script governance | High (confirmed victims) |
| Big-box retail (Gap, Lowe's, Spectrum-class) | Many third-party tags, agency-managed containers | High (confirmed victims) |
| Chat/support widgets, A/B SDKs, consent platforms | Same trust model: vendor JS runs in your payment context | Medium (same design, no specific CVE in hand) |
| npm/bundler supply chain into checkout bundles | Bundled dependency compromise = skimmer without touching the CDN | Medium (class overlap with our ai-agent-supply-chain work) |
| Browser-extension injection at checkout | Extension content scripts run with page privileges | Medium (well-documented technique, no new CVE cited here) |

## Early-warning signs to watch (negative-day signals)

1. **Script-hash drift** on checkout pages — a third-party script's bytes
   change without a vendor release note. This is *the* class signal; it fires
   before any victim admits a breach. (Our scan.py + hunt query #1 do this.)
2. **CSP violation spikes** from checkout pages in report-only mode — a
   skimmer trying to load its exfil host gets blocked and reports flood in.
3. **Fresh domains** (< 7 days old) referenced by checkout HTML — skimmer
   crews register throwaway exfil domains; QuickFetch rotates servers but
   reuses the RSA key, so *crypto-material reuse* is also a pivot signal.
4. **Tag-manager container publishes** outside change windows (B&N vector).
5. **Mailing lists / feeds:** oss-security for platform RCEs (Magento-class
   object injection), ZDI upcoming for e-commerce platform bugs, vendor
   release notes for "silent security fixes" in cache/payment modules, and
   Sansec/Unit42/PaloUnit-type research posts for new skimmer families.
6. **KEV additions** for e-commerce platform CVEs — when a Magento/Adobe
   Commerce RCE lands in KEV (as CVE-2026-45247 and CVE-2026-75650 did),
   assume skimmer crews start probing within days.

## What a team should do NOW (before there is a CVE / before you're hit)

**Inventory questions**
- List every `<script src>` on every page that can reach a payment form
  (checkout, upsell, donation, subscription). Include tag managers, chat
  widgets, A/B SDKs, consent platforms.
- Which of those are editable by a third party (agency, SaaS vendor, GTM)?
- Do you know the current hash of every one of those scripts? (If not, you
  cannot detect drift — start today.)
- Does any payment page load JS from a host you did not explicitly choose?

**Hardening**
- **SRI** on every third-party script you cannot control; pin versions where
  the vendor supports it. (scan.py flags missing SRI; mitigate.py generates
  the snippets.)
- **Strict CSP on checkout pages**: `script-src` allowlist (no
  `unsafe-inline`, no wildcards), `connect-src` limited to your PSP +
  analytics, `form-action` limited to your PSP. This is the single control
  that turns a silent skimmer into a loud CSP report.
- **Remove tag managers from checkout/payment pages** where possible; where
  not, restrict container custom-HTML templates and pin container versions.
- **Isolate the payment context**: if your PSP offers hosted fields / iframe
  injection, prefer it over same-page JS collecting raw card data — then a
  page-level skimmer cannot see PANs at all.
- **Patch e-commerce platforms and extensions on a risk basis**: the two KEV
  Magento CVEs above show the platform itself is an initial-access target.

**Monitoring / detection**
- Daily script-hash diff of checkout pages (hunt query #1).
- CSP `report-to` on checkout pages, violations paged on first-seen
  `blockedURI` (hunt query #2).
- Egress rules for exfil-shaped URLs/hosts and card-shaped POST bodies
  (`rules/skimmer_network.rules`, `rules/skimmer_exfil_url_shape.yml`).
- YARA over fetched script bundles (`rules/skimmer_js_markers.yar`) — pair
  with a known-good hash allowlist to cut FP on legitimate PSP SDKs.

**If you suspect you're hit (negative-day response)**
- Snapshot the current checkout HTML + every script it loads *before*
  remediating (evidence).
- Compare script hashes against your inventory / vendor originals.
- Check egress logs for POSTs from checkout-page referers to non-PSP hosts.
- Assume card data in the window of compromise; coordinate with your PSP and
  follow breach-notification obligations. QuickFetch's reused RSA key means
  researchers can sometimes attribute across campaigns.

## What's still unknown / unconfirmed

- The full victim list and dwell time of QuickFetch beyond the named companies
  (Sansec names Fandango, Gap, Lowe's, Spectrum as "earlier victims"; we have
  not independently verified each).
- Whether any of the historical Magento CVEs above were *used to plant*
  skimmers (the KEV records prove exploitation, not skimmer linkage).
- No CVE exists for "third-party script compromised" — it is a trust/design
  issue, not a software defect; vendor advisories will not cover it. That is
  precisely why this kit is behaviour-based.

## Kit contents

- `scan.py` — read-only exposure check (SRI gaps, CSP gaps, cross-origin
  form posts, payment fields, skimmer heuristics). Tested: 9/9 unit tests
  pass; fixtures in `tests/samples/`.
- `mitigate.py` — dry-run-by-default mitigation planner (SRI snippets,
  recommended CSP, tag-manager containment). `--apply` writes a local file
  only; never touches remote systems.
- `rules/` — Sigma (exfil URL/TLD shape), YARA (generic skimmer JS markers;
  matches fixture, not clean JS), Suricata (4 rules, load-tested on Suricata
  7.0.10: 4 loaded, 0 failed).
- `hunt/hunt_queries.md` — 7 behaviour-based hunt queries.