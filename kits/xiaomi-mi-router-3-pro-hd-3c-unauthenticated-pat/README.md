# Kit: CVE-2026-135497 — Xiaomi Mi Router 3/Pro/HD/3C unauthenticated path traversal

**Severity (per NVD):** CRITICAL, CVSS 9.3 — unauthenticated arbitrary file read **as root**.
**Record:** https://nvd.nist.gov/vuln/detail/CVE-2026-135497 (published 2026-12-10, status "Received" — treat any detail beyond the NVD record as unconfirmed).
**Patch status:** NONE — NVD states the affected products are end-of-life and no longer supported. No patch is coming.

## What it is

An nginx `alias` mismatch in the `sysapihttpd` config of Mi Router 3 (R3), Mi Router Pro
(R3P), Mi Router HD (R3D) and Mi Router 3C (R3L) lets an unauthenticated remote attacker read
arbitrary files as root via `/api-third-party/download/extdisks` (e.g. the stored admin
password hash in `/etc/config/account`). Per the NVD description the auth scheme replays a
client-supplied nonce against the stored hash, so hash read = admin login without cracking.
CWE-22 + CWE-836. Not in CISA KEV per the record; in-the-wild exploitation unconfirmed.

## Who is exposed

- Any Mi Router R3/R3P/R3D/R3L reachable from the WAN, or with its web UI reachable by an
  untrusted network. Legacy/branch/campus edges show up in asset inventories often.
- Anyone reverse-proxying or re-serving the `/api-third-party/download/` path.
- **No patch exists.** Exposure = pull off WAN, VLAN-isolate, replace hardware, rotate
  stored credentials (assume readable + replayable).

## What to do today (in order)

1. Inventory for R3/R3P/R3D/R3L (asset DB, ARP tables, DHCP fingerprints).
2. Pull affected units off the WAN; VLAN-isolate what must stay up; replace them.
3. Block `../` and encoded variants (`%2e%2e`, `%252e%252e`, `%c0%ae`, `%uff0e`) at the
   edge/WAF for all hosts — it's a whole bug class, not just this CVE.
4. Deploy the detection below on IDS/SIEM/proxy logs and hunt for prior hits.
5. Rotate every admin credential possibly stored on affected devices; treat as compromised.
6. Grep other embedded web UIs / firmware for the same nginx `alias`-mismatch class
   (`location` without trailing slash + `alias` with trailing slash under a download path).

## Files

### `check_exposure.sh` — read-only exposure check (this machine only)
Checks: local-network Mi Router presence (gateway/ARP/common Mi LAN IPs — no scanning),
local listeners serving the vulnerable endpoint, local nginx alias-mismatch config, and
whether a local Suricata/WAF already blocks `../`. Prints a clear verdict; exits 0 clean,
1 if exposure found.
```bash
bash check_exposure.sh
```

### `mitigate.sh` — hardening, DRY-RUN by default
Prints what it would change; only changes things with `--apply`. Covers a local nginx edge
block for traversal patterns, Suricata rule install, and an alias-mismatch sweep of local
nginx config. Network-level steps (pull off WAN, isolate, replace, rotate) are listed as
checklist items — this script never attempts them.
```bash
bash mitigate.sh            # dry run
bash mitigate.sh --apply    # actually change local config (none found on a clean box)
```

### `detection/suricata/cve-2026-135497-xiaomi-extdisks.rules` — Suricata/Snort
- `sid:2026135497` — raw unencoded traversal in the request URI (`extdisks../`).
- `sid:2026135498` — percent-encoded traversal matched on the raw request payload
  (`%2e%2e`, `%252e%252e`, `%c0%ae`, `%uff0e`), pre-URI-normalisation.
- `sid:2026135499` — the endpoint being hit at all. Broad signal: enable only where
  legitimate `/api-third-party` traffic is not expected (honeypot/OT/legacy VLAN, ISP edge
  monitoring).
Tested end-to-end in Suricata 8.0.8 (jasonish/suricata docker) against a synthetic pcap —
all three fire on hostile shapes, none on benign traffic (see `tests/test_suricata.sh`).

### `detection/sigma/*.yml` — Sigma rules for SIEM
- `...-access.yml` — proxy/web logs showing the endpoint **with** traversal (raw or encoded).
- `...-endpoint.yml` — any hit on the endpoint (policy signal; enable where it's always hostile).
Parse-tested with pySigma `SigmaCollection`. Adapt `logsource` to your SIEM.

### `detection/yara/cve-2026-135497-xiaomi-extdisks.yar` — YARA
Matches the vulnerable config shape: nginx `sysapihttpd` config with an
`/api-third-party/download/extdisks` location + trailing-slash `alias`, for firmware/rootfs
scans. Compile/match-tested with yara-python (`tests/test_kit.py`).

### `detection/hunt/hunt.md` — hunt queries
Splunk SPL, Microsoft KQL, and plain grep/jq queries for: extdisks hits, traversal shapes,
follow-up reads of `/etc/config/account`, and post-exploitation admin-hash login patterns.

### `tests/` — test harness
- `test_kit.py` — YARA compile+match, Sigma YAML/pySigma parse, check_exposure read-only,
  mitigate dry-run changes nothing. Run: `.venv/bin/python tests/test_kit.py`
- `test_suricata.sh` — docker Suricata: rule syntax check + synthetic-pcap alert assertions.
  Run: `bash tests/test_suricata.sh` (needs docker).
- `test_nginx_block.sh` — docker nginx: proves the block `mitigate.sh` generates 403s the
  traversal shapes (raw/encoded/double-encoded) and still allows legitimate traffic through
  (including `/index.html` outside the blocked location, even with `--deny-all`).
  Run: `bash tests/test_nginx_block.sh` (needs docker).
- `make_test_pcap.py` — builds the synthetic pcap (RFC 5737 TEST-NET addresses only;
  defensive validation traffic, no exploit code).

## Defensive-only note

This kit contains detection rules, hunt queries, and hardening scripts only. The request
shapes in the test pcap are the benign-documentation forms of the URL described in the NVD
record, pointed at TEST-NET documentation addresses. No exploit code, no external targets.

## Unknown / unconfirmed

Earlier disclosure date, researcher name, public PoC existence, affected firmware versions,
any in-the-wild exploitation (KEV says no, per the record). The VulnCheck advisory and
Xiaomi MISRC page could not be loaded during investigation.
