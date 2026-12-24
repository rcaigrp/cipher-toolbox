# Kit: Letta self-hosted compose.yaml exposure (CVE-2026-150649 + cluster)

Defensive detection/hardening kit for teams that self-host **Letta through 0.16.8**
using the legacy `letta/letta` Docker image / `compose.yaml`.

## The threat (confirmed facts)

The shipped `compose.yaml` (verified at commit `1131535…`, linked from NVD) is the
root of a four-CVE cluster, all confirmed in NVD records as of 2026-12-12:

| CVE | NVD status | CVSS (NVD) | What it is |
|---|---|---|---|
| **CVE-2026-150649** | Received (2026-12-12) | 9.3 CRITICAL, CWE-1392 | `compose.yaml` exposes the `letta_db` PostgreSQL **superuser** on host port 5432 with default `letta`/`letta` creds. Remote unauthenticated attacker can read/modify every tenant's agents, messages and secrets, and run OS commands via `COPY … FROM PROGRAM`. |
| CVE-2026-77936 | Awaiting Analysis (2026-10-20) | 9.3 CRITICAL | Same file omits `LETTA_SERVER_SECURE`, so `CheckPasswordMiddleware` is never added and **every REST route is unauthenticated** (port 8283), including `POST /v1/tools/run` (arbitrary Python in the server container) and `/v1/admin/*`. |
| CVE-2026-77937 | (see NVD) | 9.3 | Auth bypass via a self-asserted user-id header (`x-letta-user-id`) → tenant impersonation. |
| CVE-2026-77938 | (see NVD) | 9.2 | Admin `model` endpoint usable as SSRF pivot (cloud metadata). |

**Exploitation status:** NVD shows `known_exploited=false` for CVE-2026-150649; not in
CISA KEV. Public proof-of-concept *walkthroughs* exist (Lasso advisory for 77936);
no confirmed in-the-wild exploitation found. This is a configuration-flaw cluster:
your detection surface is host/config/log behaviour, not malware signatures.

**Vendor response (headline):** the legacy `letta/letta` Docker image and the
`letta-ai/letta` server repo are **end-of-life as of 2026-12-08** (repo archived,
EOL notice on Docker Hub). There is **no fixed version of the legacy server** — the
fix is migrating to the new hardened app-server image (non-default auth token
required, DB on a private network, no published 5432, `LETTA_PG_URI` + token auth).

## Who is exposed

- Any deployment running the legacy `letta/letta` image with the shipped
  `compose.yaml` (or a derivative that kept `POSTGRES_USER/PASSWORD=letta`,
  `"${LETTA_PG_PORT:-5432}:5432"` publishing, and no `LETTA_SERVER_SECURE`).
- Worse if port 5432 or 8283 is reachable beyond localhost (cloud SG open to the
  internet, 0.0.0.0 bind, corporate LAN).
- Fresh installs of the new app-server image with a non-default auth token are not
  in this class — but verify your token is not default.

## Action priority

1. **Assume compromised if the legacy compose ran anywhere reachable.** Rotate every
   secret the server stored (`LETTA_PG_URI`, `OPENAI_API_KEY`, org/user tokens).
2. Migrate to the new hardened app-server image. Changing a password is not a fix:
   the legacy server is EOL and will not be patched.
3. Hunt the indicators in `detection/hunt.md` across the fleet for the exposure
   window (first deploy of the legacy compose → migration date).

## Files

- `detection/` — Sigma rules (postgres + Letta server web logs), YARA rules
  (vulnerable `compose.yaml` / env files found on disk), Suricata rules (network
  tells on 8283 and Postgres `COPY … PROGRAM`), and `hunt.md` (Splunk SPL, KQL,
  grep/jq one-liners).
- `check_exposure.py` — **read-only** check of THIS machine: listening sockets on
  5432/8283, Docker containers publishing those ports, on-disk vulnerable
  `compose.yaml`/env files, `letta` server version if present. Prints a verdict.
- `mitigate.sh` — hardening steps from vendor guidance (unpublish 5432/8283,
  set `LETTA_SERVER_SECURE=true`, stop the legacy container, secret-rotation
  checklist). **Dry-run by default**; only with `--apply` does it change anything.
- `tests/` — sample vulnerable compose/env files and log lines used to test the
  rules (fake credentials only, test fixtures).

## Tested (2026-12-12, on this machine only)

- `tests/test_rules.py`: **ALL CHECKS PASSED (exit 0)** — YARA compiles
  (yara-python 4.5.4) and matches the vulnerable fixtures but not the hardened
  one; all 3 Sigma rules parse and match/ignore the correct synthetic log
  lines; all 5 Suricata rules pass header-syntax validation (suricata binary
  not installed here, so `suricata -T` was not run — see tests/TESTING.md).
- `check_exposure.py`: exit 0 "CLEAN" on this machine; with a planted
  vulnerable compose file it flags all four patterns and exits 1 "EXPOSED".
- `mitigate.sh`: dry-run leaves files byte-identical (verified with diff);
  `--apply` in a sandbox makes 5 changes, output re-parses as valid YAML,
  creds file written mode 600, backups kept, second run idempotent.
- `tests/test_tools.sh` — functional tests for `compose_py_helper.py` and
  `mitigate.sh` (rotate/set-secure/bind-localhost, dry-run, syntax).
- Full details and the 11 bugs found/fixed during testing: `tests/TESTING.md`.
