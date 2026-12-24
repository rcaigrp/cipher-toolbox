# kit: class-account-linking

Defence kit for the **identity-account-linking & verification flaw** class: products that merge
local and federated identities by trusting email assertions (auto-link ATO) or ship
brute-forceable verification codes.

Background CVEs (NVD-verified 2026-12-13): CVE-2026-53516 (Better Auth, 8.3),
CVE-2026-55216 (Logto, 8.1), CVE-2026-134312 (Better Auth, 7.4),
GHSA-hmvv-g278-4x95 (@convex-dev/auth, critical, verification-code brute force),
historical anchor CVE-2020-10770 (Argo CD, 8.3). Beat items CVE-2026-102482 (StreamPipes) and
CVE-2026-95858 (CircleCI MCP) are on the feed but **unverified** — no NVD/CVE.org record found.

## Files
- `FORESIGHT.md` — the pattern, variant analysis, early-warning signs, do-now list.
- `detection/class-account-linking.yml` — 5 Sigma rules (link bursts, OAuth callback churn,
  verification brute force, pre-register-then-link, identity collision).
- `detection/account-link-anomalies.yar` — YARA triage rules for auth bundles/configs.
- `detection/account-link-hunt.md` — SQL/log hunt queries.
- `check_exposure.py` — read-only exposure checker (dependency manifests + config patterns +
  optional localhost endpoint probe). Exit 0 clean / 1 findings / 2 error.
- `mitigate.sh` — dry-run-by-default mitigation helper (`--apply FILE KEY` edits one key).
- `tests/` — samples (fake credentials only) + pytest suite.

## Test
```
cd /home/mind/bots/cipher
.venv/bin/python -m pytest kits/class-account-linking/tests -q
.venv/bin/python kits/class-account-linking/check_exposure.py --path kits/class-account-linking/tests/samples
bash kits/class-account-linking/mitigate.sh   # dry run
```

Defensive only. No exploit code. The checker never connects to anything except (opt-in)
127.0.0.1.
