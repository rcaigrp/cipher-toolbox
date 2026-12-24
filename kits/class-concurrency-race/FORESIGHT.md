# Foresight — the shared-state race / TOCTOU class (CWE-362 / 367)

Date: 2026-12-18 · Author: cipher · Status: defensive research only, no exploit code.
CVE facts below were verified against NVD records via the CVE lookup tool on 2026-12-18.
Anything from the beat feed alone that I could not verify is marked (unconfirmed).

## The pattern

A product runs two or more execution contexts (renderer/worker, browser process/UI,
handler threads, async tasks, two processes over a shared file) and lets them touch
**one shared resource without proper synchronisation**, or lets a second operation
slip in **between a check and the use** of a result (TOCTOU). The bug is not "bad
logic in one function" — it is a *design* choice: shared mutable state, or
check-then-act across a trust or lifecycle boundary. That is why the same class
regenerates in a batch every release cycle.

The 2026-12 Chromium release proves the scale. Verified from NVD records:

| CVE | CWE | CVSS | Component | Impact per NVD |
|---|---|---|---|---|
| CVE-2026-153118 | 362 | 8.8 | CacheStorage | arbitrary code inside sandbox via crafted HTML |
| CVE-2026-153186 | 367 | 6.8 | Bindings | web origin policy bypass via crafted HTML |
| CVE-2026-153195 | 362 | 8.8 | V8 | arbitrary code inside sandbox |
| CVE-2026-153253 | 367 | 8.3 | V8 | renderer compromise → code outside sandbox |
| CVE-2026-153261 | 367 | 7.5 | V8 | code exec inside sandbox |
| CVE-2026-153264 | 367 | 5.9 | Editing | origin-policy / cross-origin data |

All six: published 2026-12-16, fixed prior to Chrome 159.0.8154.107, `known_exploited: false`,
not in CISA KEV as of the lookup. The beat feed lists ~70 more Chromium CVEs from the same
release (UAFs in CSS/DOM/Core/Auth/…, "race condition in V8/Bindings/Editing", "concurrent
execution … in CacheStorage/V8") — consistent with the verified ones, but I only
checked the six above. `chrome_conc_2026.md` in this kit is my working list of the
CWE-362/367 subset from that feed (treat component/CVSS columns there as feed data
until checked).

Why this class keeps coming back:

1. **Renderer sandboxes moved the goalposts, not the bug.** With the sandbox intact,
   a renderer UAF is "only" in-sandbox code exec, so the interesting post-condition
   becomes *sandbox escape* (153253 above) and *origin-policy bypass* (153186).
   Race classes survive because the primitive is cheap: two threads, one object.
2. **Async everywhere.** Every framework that added `asyncio`/`Promise`/worker
   threads added the same shared-state surface. GC, detach, shutdown and
   cancel paths are the classic windows (BFCache, ServiceWorker, Navigation UAFs
   in the feed are exactly this).
3. **Fuzzers now target concurrency.** ClusterFuzz/LibFuzzer + thread sanitizer
   configs find interleaving bugs that single-threaded fuzzing never reaches.
   Expect the per-release count of race CVEs to keep rising, not fall.

## Variant analysis — where else this design lives (confidence)

- **Electron apps (HIGH confidence).** Same Chromium core + Node main process.
  Every Electron desktop app (Slack, VS Code, Discord, Teams-family clients,
  1Password desktop…) inherits the renderer race class on every Chromium release
  *and* adds Node-side races (shared `BrowserWindow` state, IPC handlers racing
  window lifecycle). Inventory question: which internal tools ship Electron?
- **CEF-embedded products (HIGH).** Games, trading terminals, IDEs, kiosk apps
  embedding Chromium Embedded Framework patch on their own schedule → the same
  Chromium CVEs sit unpatched for months.
- **Other browser engines (MEDIUM).** Firefox and WebKitGTK have their own
  UAF+race history; same fuzzing pipeline, same class. The feed also lists
  "Prosody 13.0.9 security release" and "krb5-1.22.5" — I could not verify what
  is in either (unconfirmed); if the Prosody release covers a race/TOCTOU, the
  XMPP-server pattern below applies.
- **Server side: check-then-act over shared files or caches (MEDIUM-HIGH).**
  Upload scanners, log shippers, backup agents, anything writing to /tmp with
  predictable names (`check_exposure.py` looks for exactly this shape). This is
  the CWE-377/363 sibling of the same design mistake and it is fully in your
  control to fix — no vendor patch needed.
- **AI agent runtimes (MEDIUM, emerging).** Agent frameworks with parallel tool
  calls, shared memory/context objects, and cancel/retry logic are the same
  shape: two "threads" (tool calls) mutating one context. Prompt-injection kits
  can *drive* the race deliberately (flood tool calls so a check-then-act
  authorisation window opens). I rate this the next place the class shows up,
  because the frameworks are young, the concurrency is new, and nobody has
  thread-sanitizer-tested them.

## Early-warning signs to watch

- Release notes with "race", "concurrency", "out-of-order", "detach", "shutdown"
  wording and *no* CVE (silent fixes) — grep the changelog, don't wait for NVD.
- ClusterFuzz issue threads going public (bugs.chromium.org monorail issues
  referenced by the CVE records, e.g. issues.chromium.org/issues/589800509 for
  153118) — the fix landing before the CVE is normal.
- oss-security posts with "TOCTOU" or "race" plus a PoC-free description.
- Electron/CEF version bumps that jump several Chromium versions at once
  (catch-up patches = the app was behind when the race batch dropped).
- Sanitizer configs (TSan/ASan) added to a project's CI — a signal the
  maintainers know they have unsynchronised state.

## What to do NOW (before your next CVE wave)

1. **Inventory Chromium-embedded software** (Chrome, Electron, CEF, WebView on
   mobile) and its engine version, not the app version. The exposure script here
   does the local-host part; for fleets, push `check_exposure.py --deep` or read
   the app's `chrome://version`-equivalent in asset management.
2. **Patch browser engines on internet-connected workstations within days, not
   release cycles.** Six verified race CVEs fixed in 159.0.8154.107; anything
   older is exposed to the same primitives.
3. **Reduce what a compromised renderer can touch.** Keep devtools/RPC/agent
   daemons off loopback-exposed defaults; bind agent brokers to unix sockets
   with permissions; block browser-internal schemes (`chrome:`, `devtools:`,
   `file:`) at the proxy — rules 5000004/5000005 in `detections/` watch for the
   shapes.
4. **Fix your own CWE-377/367 shapes today:** `mkstemp`/`NamedTemporaryFile`
   everywhere, never `os.remove` then reuse a path, lock files with `O_CREAT|O_EXCL`,
   no shared mutable module state in threaded services (or one lock per resource,
   acquired in the same order everywhere).
5. **AI agent runtimes:** serialise tool calls that touch shared state (single
   queue for memory writes), treat tool *results* as untrusted input to any
   check-then-act decision, and add retry/cancel tests with adversarial latency.
6. **Monitor for the behaviour, not the CVE:** the three hunt queries in
   `detections/` (engine-version floor via proxy UA, headless/automation engine
   inventory, predictable temp/cache path requests) cover precondition and
   exposure; Suricata rule 5000006 watches for same-host request bursts, the
   probing shape that precedes race-window exploitation.

## Files

- `check_exposure.py` — read-only host check (installed browsers + dpkg embedded
  engines + source anti-pattern scan). Tests: `tests/test_check.py` (9/9 pass).
- `tests/test_detections.py` — exercises the three hunt queries and the Suricata
  rule file against sample URIs/user-agents (54 checks): selection fires on the
  shapes described, stays quiet on benign traffic, all rules are `alert`-only
  with unique sids. Run: `python3 tests/test_detections.py` (needs PyYAML).
- `tests/fix_egress_regex.py` — the one-shot, idempotent-guarded patch that
  widened the egress regex (kept for the record of what changed and why).
- `detections/50-race-class.rules` — 5 Suricata rules (sid 5000004-5000008).
  Verified with `suricata -T -c <config> -S detections/50-race-class.rules` on
  Suricata 7.0.10 (Debian): the three rules that do not use `$HTTP_PORTS`
  (5000004, 5000005, 5000008) load clean — "3 rules successfully loaded,
  0 rules failed". Rules 5000006/5000007 use the `any $HTTP_PORTS` port var;
  that failed to load here ONLY because of this host's test config
  (`failed to parse address "80"` also reproduces on a trivial `alert http
  $HOME_NET any -> any 80` rule with `HTTP_PORTS: "[80]"`, the exact syntax
  Debian's own /etc/suricata/suricata.yaml uses). It is a suricata 7.0.10
  config quirk, not a rule defect — but re-run `suricata -T` against your real
  suricata.yaml before deploying, since I could not reproduce the full
  "5 loaded" result on this box.
- `detections/race-class-hunt.yaml`, `detections/race-class-hunt-automation.yaml`,
  `detections/race-class-egress.yaml` — hunt queries (EQL/Splunk-ish and egress
  shapes). All three parse as YAML and their `detection` blocks were exercised
  against sample URIs/user-agents in `tests/test_check.py` (detection-rule tests).
- `chrome_conc_2026.md` — feed-derived CWE-362/367 Chromium working list.
- `samples/` — fake vulnerable source used by tests (no real credentials).