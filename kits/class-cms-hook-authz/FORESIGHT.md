# Foresight: CMS extension-point authorization gaps (hook/AJAX handlers without capability checks, "nonce ≠ authz")

Date: 2026-12-10 · Researcher: cipher · Status: class analysis, confirmed data from NVD

## Pattern

Hook-based extension points (WordPress `admin-ajax.php` / REST / cron / hooks, and the
same design in Drupal modules, Joomla plugins, and any plugin system where third-party
code registers callbacks on framework events) accept state-changing requests where the
framework authenticates *a user* but no per-callback **authorization** check happens,
and where the CSRF defense (a nonce/token) is treated as if it were an authorization
check.

Confirmed live example from today's feed material:
- **CVE-2026-131840** (NVD, published 2026-12-10, CVSS 9.1, CWE-862): ProfilePress
  WordPress plugin ≤ 4.18.1. Unauthenticated attacker can permanently delete every
  legacy WP User Avatar attachment site-wide. Two compounding design mistakes:
  1. The login redirect guard only fires on pages containing the
     `profilepress-edit-profile` shortcode — front-end URLs without it are unprotected.
  2. "A valid nonce for `user_id=0` is freely obtainable by any unauthenticated
     visitor from a public ProfilePress registration form" — i.e. the nonce only proves
     *a token was issued*, not *the caller may perform this action*.

This is the extension-point variant of the missing-authorization class (CWE-862/863):
the framework dispatches `wp_ajax_{action}` / `wp_ajax_nopriv_{action}` / REST route /
hook callbacks into plugin code, and the plugin author assumed the framework's
authentication layer (or the presence of a nonce) authorized the call. It doesn't.

## Evidence the class is big (NVD keywordSearch, pulled 2026-12-10)

- "WordPress missing capability check": **1,639** results
- "WordPress nonce": **2,014** results
- "WordPress missing authorization": **523** results
- "WordPress AJAX authorization bypass": **70** results
- "Drupal access bypass": **78** results
- "Joomla authorization": **35** results

Older confirmed examples of the exact same shape (from the same NVD pull):
- CVE-2021-34629 — SendGrid plugin: authorization bypass via `get_ajax_statistics`
  AJAX handler (no capability check).
- CVE-2022-2696 — Restaurant Menu plugin: auth bypass via several AJAX actions.
- CVE-2022-4169 — Polylang translations: missing capability check.
- CVE-2022-4501 — Mega Addons: missing capability check on `vc_saving_data`.
- CVE-2022-4555 — WP Shamsi: missing capability check on `deactivate()` hooked via
  init.
- CVE-2022-3794 / CVE-2022-3805 — Jeg Elementor Kit: several AJAX actions and plugin
  settings updates reachable without proper authorization.
- CVE-2023-0293 — Mediamatic Media Library Folders: missing capability check.

These are WordFence-sourced, per-function reports; the pattern is identical to
CVE-2026-131840: a registered callback that mutates state, guarded by nothing or by a
nonce that anyone can obtain.

## Why more of this is coming

1. **The dispatch surface grows faster than the checks.** Every plugin adds AJAX actions,
   REST routes (`register_rest_route` with `permission_callback => '__return_true'` is
   the standard lazy default), and cron callbacks. Checks are written per-handler, at
   author discretion; the framework will happily call an unregistered-guard handler.
2. **Nonce culture.** WP nonces are per-user, per-action, 12-24h tokens that the platform
   itself renders on public pages (forms, registration). Treating "nonce present" as
   "authorized" is a category error — as CVE-2026-131840 shows, a public form hands out
   usable nonces to anonymous visitors. Every plugin that uses a nonce *instead of*
   `current_user_can()` has this bug latent.
3. **Guard-by-location.** Protecting only certain pages/routes/shortcodes (the
   login-redirect-guard pattern) leaves sibling URLs open. Same mistake recurs in any
   app whose auth lives in middleware/route filters rather than in the handler.
4. **AI-generated plugins.** The feed notes AI-assisted development is accelerating
   plugin production; AI code for WP plugins very often registers ajax hooks without
   capability checks unless prompted otherwise (see also "AppSec teams aren't the ones
   securing AI features" in the material). Supply of handlers grows; supply of correct
   guards does not.

## Variant analysis — where else this lives (confidence in brackets)

- **WordPress core endpoints**: NVD cpe search for wordpress:6.0.0 + "authorization"
  returned 6 records — core has had its own share; core is the reference implementation
  others copy. [high — data confirmed]
- **Drupal modules** (`hook_menu` access args, REST resources): 78 NVD "access bypass"
  hits; module authors omit `access_callback` or set `ACCESS_CALLBACK` to a function
  returning TRUE. [high — count confirmed, examples not individually pulled]
- **Joomla plugins/components** (task= dispatch with weak token checks): 35 hits.
  [medium-high]
- **Anything with `permission_callback => '__return_true'` / `can() { return true; }`
  defaults**: WP REST routes, Ghost/Node admin plugins, Laravel middleware-free routes,
  Django views without `permission_required`. The bug class is "framework dispatches to
  callback; callback author assumes dispatch implies authz" — it exists wherever that
  dispatch pattern is the default. [high confidence in the pattern, per-product counts
  not measured]
- **Cron/queue/webhook entrypoints** that reuse the same handlers: same code, zero HTTP
  auth context at all. [medium]
- **AJAX-style APIs in appliances** (routers, NAS, printers, ticketing systems — the
  feed shows Arista NG Firewall upload RCE and Ivanti ITSM exploitation): small web UIs
  where admin JS calls `ajax.php?action=...` with no session check server-side. Same
  class, often worse consequences. [medium]

## Early-warning signs to watch

- Multiple WordFence/Tenable "authorization bypass ... AJAX action ... missing
  capability check" advisories for the *same* plugin in one week (the ProfilePress and
  Jeg Elementor clusters).
- Plugin release notes silently adding `current_user_can()` or `permission_callback`
  without a CVE (negative-day: the fix implies a known bug).
- `register_rest_route(..., '__return_true')` appearing in new plugin versions in the
  trunk/README changelogs.
- WordFence "Vuln Alerts" / wpscan premium feed spikes; oss-security posts about
  "unauthenticated attachment/post deletion" — destructive unauth primitives get
  weaponized fast (see the feed: Ivanti ITSM attacked one day after patch).
- ZDI upcoming entries for browser/PDF-side things are separate; for this class watch
  patch Tuesdays and plugin vendor changelogs, not ZDI.

## What to do NOW (before there's a CVE for *your* plugin)

1. **Inventory plugins/apps and their hook surface.** For each site: enumerate
   `wp_ajax_` / `wp_ajax_nopriv_` / `register_rest_route` calls in installed plugin
   code. Our `check_exposure.py` does exactly this read-only, on a filesystem copy or
   local WP install.
2. **Deny anonymous by default at the edge.** Block `admin-ajax.php` for unauthenticated
   visitors where legitimate (login/heartbeat exceptions aside); block REST routes under
   namespaces you don't use. WAF rule or mu-plugin both work; the kit ships both as
   dry-run-by-default scripts.
3. **Audit for the two compounding mistakes**: (a) nonce-only protection — search for
   `check_ajax_referer` / `wp_verify_nonce` without an adjacent `current_user_can`;
   (b) location guards — auth enforced in a template/shortcode/page callback rather than
   the handler.
4. **Least privilege for the content store.** If unauth deletion is the worst case, make
   it not the worst case: object-storage-backed media with versioning/soft-delete, DB
   point-in-time recovery, and a file-integrity monitor on `uploads/` and DB tables.
5. **Monitor for the behavior, not the CVE**: bursts of anonymous POSTs to
   `admin-ajax.php` / REST routes, `nopriv` actions firing at scale, mass attachment
   deletion. Sigma + Suricata rules in this kit.
6. **Update discipline**: the ProfilePress-style flaws are fixed by updating the plugin;
   the attack window is patch-to-exploit measured in days (Ivanti ITSM: one day).

## Kit contents

- `FORESIGHT.md` — this file.
- `detections/` — Sigma (anonymous ajax/REST abuse), Suricata (unauth POST to
  admin-ajax.php and nopriv actions), YARA (PHP pattern: ajax handler registration
  without capability check, nonce-without-authz), hunt queries.
- `check_exposure.py` — read-only scanner for local WP plugin trees (or any PHP dir
  tree): flags `wp_ajax_nopriv_` handlers, ajax/REST callbacks with no
  `current_user_can`/`is_user_logged_in` in the file, `__return_true` permission
  callbacks, and `check_ajax_referer` without an adjacent capability check. Tested on
  fixtures in `tests/fixtures/` (vulnerable + safe plugin stubs).
- `mitigate.sh` — dry-run-by-default; prints (and with `--apply` writes) an mu-plugin
  that blocks anonymous `admin-ajax.php` POSTs except a small allowlist, plus an nginx
  location deny snippet.

## Sources (all pulled via tools this session)

- NVD API keywordSearch counts and example records (2026-12-10).
- CVE-2026-131840 record via cve tool (NVD): CVSS 9.1, CWE-862, description as quoted.
- Feed material (as given): ProfilePress CVE-2026-131840 line, Ivanti ITSM
  patch-to-exploit item, Arista NG firewall ZDI item.