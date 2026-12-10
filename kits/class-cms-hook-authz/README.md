# Kit: class-cms-hook-authz

Defense kit for the **CMS extension-point authorization class**: hook/AJAX/REST
callbacks registered by plugin authors without capability checks, protected by a CSRF
nonce that is treated as authorization, or guarded only on certain pages/routes
("location guards"). Reference flaw from the 2026-12-10 material: CVE-2026-131840
(ProfilePress WordPress plugin ≤ 4.18.1, CVSS 9.1, CWE-862 — unauthenticated
site-wide attachment deletion; a `user_id=0` nonce obtainable from a public form).

Read `FORESIGHT.md` first — it has the pattern, NVD class counts, variant analysis,
early-warning signs, and what to do before a CVE hits your stack.

## Contents

| File | What it is |
|---|---|
| `FORESIGHT.md` | Class analysis and pre-CVE guidance |
| `check_exposure.py` | Read-only scanner: flags `wp_ajax_nopriv_` handlers, handlers with no capability check, REST `__return_true` permission callbacks, nonce-as-authz smells |
| `mitigate.sh` | Dry-run-by-default: generates a mu-plugin blocking anonymous AJAX POSTs (small allowlist) + nginx edge snippet; writes only with `--apply` |
| `detections/anonymous_ajax_abuse.yml` | Sigma: anonymous POST bursts to admin-ajax.php / wp-json |
| `detections/rest_delete_storm.yml` | Sigma: mass DELETE to REST v2 (impact side, plugin-agnostic) |
| `detections/cms_hook_authz.rules` | Suricata: anonymous POST burst to admin-ajax.php; action POSTs without any nonce field |
| `detections/wp_handler_authz_smell.yar` | YARA: PHP triage heuristic (hit = review by hand, not proof) |
| `detections/hunt_queries.md` | SIEM hunt queries (anon ajax, REST destructive calls, deletion storms, nonce reuse, action enumeration) |
| `tests/` | Fixtures (fake data) + `test_check_exposure.py` |

## Tested on this computer (2026-12-10)

- `python3 tests/test_check_exposure.py` → **PASS: 4/4 fixture checks** (exit 0):
  vulnerable fixture → exit 1 with HIGH + nonce smell; safe fixture → exit 0 clean;
  mixed fixture → flagged; REST `__return_true` fixture → HIGH.
- `yara -w detections/wp_handler_authz_smell.yar tests/fixtures/*`: matches the
  vulnerable fixture only (both rules fire); no match on safe or mixed fixtures.
  The YARA rule is file-level ("no capability check anywhere in the file"), so the
  mixed fixture — which has a `current_user_can` check for its other handler — is
  intentionally not a hit; per-handler review of nopriv hooks in files that mix
  guarded and unguarded handlers is what `check_exposure.py` flags (MEDIUM).
- `./mitigate.sh` (dry run) → prints mu-plugin + nginx snippet, writes nothing
  (exit 0).
- Sigma rules parse as valid YAML (`yaml.safe_load`, all files OK). Suricata rules
  were not load-tested (no suricata binary installed here); treat `sid:20261210/11`
  as draft.

## Usage

```bash
# scan a local copy of a WP install (read-only, no network)
python3 check_exposure.py /path/to/wp-content/plugins

# preview mitigation, then apply to a local WP content dir if you choose
./mitigate.sh --wp-content /path/to/wp-content            # dry run
./mitigate.sh --wp-content /path/to/wp-content --apply    # writes mu-plugin
```

## Notes and limits

- `check_exposure.py` is file-level heuristics: a capability check anywhere in the
  file downgrades (never hides) a nopriv finding, because the real bug is
  per-handler. Treat every hit as a manual review item.
- Fixtures contain fake data only; no credentials anywhere in the kit.
- This class is only mitigated at the edge; the durable fix is per-handler
  `current_user_can()` in plugin code (upstream).