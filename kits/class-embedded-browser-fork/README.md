# class-embedded-browser-fork

Defense kit for the class: products that embed a fork of Chromium (Electron, CEF, CefSharp,
app WebViews) inheriting browser CVE batches on their own, slower update cadence — invisible
to normal browser-update policy.

Trigger: a 50+ CVE Chromium batch on the beat (2026-12-19) plus Electron's 75 open GHSA advisories.

## Contents
- `FORESIGHT.md` — the pattern, variant analysis, early-warning signs, what to do now.
- `check.sh` — READ-ONLY local exposure check: finds installed Electron/CEF apps, reads their
  embedded engine versions, flags engines below a baseline Electron major. No scanning, no
  execution of app code.
- `tests/test_check.sh` — runs check.sh against `samples/` plus synthetic app layouts
  (old-app = stale, new-app = ok, plus --help / bad-argument exit codes).
- `tests/test_detections.sh` — read-only syntax checks for `detections/`: Sigma rules
  parse as YAML, Suricata rules must LOAD under `suricata -T` (skip, not pass, when
  suricata is absent), and every file named in the README/FORESIGHT exists.
- `detections/` — 2 Sigma rules (renderer→shell execution chain; app resources-dir tamper),
  1 hunt query file (fleet inventory of stale engines + elevated-app question),
  3 Suricata rules (update-plane cleartext/allowlist/user-agent inventory signals; generic, tune first).
- `samples/` — fake test apps for check.sh (no credentials, test-only).

## Test status (verified 2026-12-19 on this machine)
- `./tests/test_check.sh` → ALL TESTS PASSED (18), exit 0.
- `./tests/test_detections.sh` → ALL DETECTION TESTS PASSED (15 passed, 0 skipped), exit 0.
  Suricata 7.0.10 test mode: "3 rules successfully loaded, 0 rules failed".
- `./check.sh --help` → exit 0 and prints usage.
- `./check.sh` on this machine (real dirs) → exit 0, 0 apps found (no Electron apps installed here).
- Negative check on the Suricata gate: hand-breaking a pcre in a copy of the rules file
  makes `suricata -T` exit 1 with "Loading signatures failed", and the test reports FAIL.

Defensive only. No exploit code anywhere in this kit.