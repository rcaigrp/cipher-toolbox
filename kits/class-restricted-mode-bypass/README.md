# Kit: class-restricted-mode-bypass — "read-only" guards that aren't

**Class:** a restriction (read-only mode, admin-path guard, tenant scope,
safe mode) implemented as a *filter in front of an operation* rather than as a
property of the underlying capability. It fails whenever a second syntax,
forwarding path, identity or resource layer reaches the same effect.

**Confirmed instances this week (all verified in NVD / vendor lists):**
- CVE-2026-154815 — Apache IoTDB MCP Server 0.3.0–<0.4.0: "strict read-only
  mode still lets `SELECT ... INTO` write data" (CWE-863, fixed 0.4.0).
- CVE-2026-150752 — Apache Jena Fuseki ≤6.3.0: SPARQL `SERVICE` operations
  bypass restrictions on administration operations (CWE-647, fixed 6.4.0).
  Related same-product: CVE-2026-150738 (SHACL SERVICE check bypass, 6.3.0).
- CVE-2026-24013 — Apache IoTDB 1.3.3–<2.0.8: forged `sessionId` in Thrift
  RPC returns query results without authentication (CVSS 9.1, CWE-290).
- CVE-2026-154844 — OpenStack Manila <23.0.2: crafted IPv6 scope id injects
  lines into NFS export config; share host root fs exported rw (CVSS 9.0,
  CWE-93, OSSA-2026-059).
Historical: runc CVE-2019-5736 / CVE-2024-21626 (isolation boundary),
HSQLDB CVE-2022-41853 (restricted mode missed CREATE ALIAS), ActiveMQ
CVE-2026-40914 (STOMP send/consume credential still lets the caller extend
the address's routing-type past what the guard grants), taffydb CVE-2019-10790
(forgeable index bypasses query conditions).

## Contents
- `FORESIGHT.md` — full pattern, variant analysis, early-warning signs, what
  to do NOW.
- `check_restricted_mode.py` — read-only exposure check: config scan for
  advertised read-only/safe modes, static manifest audit (guard-vs-effect
  mismatch), optional read-only DB privilege probe and single-request HTTP
  probe. Exits 1 on high findings. Never writes, never sends payloads.
- `detection/sigma_readonly_violation.yml` — 2 rules: write from a
  read-only-marked session; write-shaped statement from a read-only role.
- `detection/yara_restricted_guard.yar` — inventory sweep for components
  advertising restrictions (triage, not verdicts).
- `detection/hunt.md` — hunt queries across DB audit, access logs, exports
  files, k8s audit.
- `tests/` — fixtures + `selftest.sh`.

## Tested on this computer
- `tests/selftest.sh`: **13/13 pass** — bad manifest → exit 1; good manifest →
  exit 0; advertised-guard manifest flags the write tool and nothing else;
  unclaimed-restriction manifest stays medium (exit 0); missing manifest →
  exit 2; config-scan fixture detection (exit 0, names the file); snake_case
  read-only flag + insert still high; `--help` → exit 0.
- `sigma check detection/sigma_readonly_violation.yml`: exit 0, 0 errors,
  0 condition errors (the 3 remaining are MEDIUM tag-style suggestions).
- `yara detection/yara_restricted_guard.yar tests/`: exit 0, matches
  `manifest_good.json`, `manifest_bad.json` and `selftest.sh` (the
  `manifest_writeonly.json` fixture deliberately advertises no restriction,
  so it has nothing for this inventory rule to string-match).
- `--dsn` with no psycopg installed: reports the skip and exits 0 (no crash).
- `--url` against a local throwaway server: admin path answering 200 with
  different content → medium; an all-404 server → `ok`. Baselines with GET,
  the same method the probes use.

## Safety
Defensive only: no exploit code, no write statements, no scanning of hosts
you don't own. The DB probe uses `EXPLAIN`/privilege-catalog reads only.
