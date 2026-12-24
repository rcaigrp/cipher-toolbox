# SeaDoc sdoc-server prototype pollution kit (CVE-2026-157897)

Defensive detection and hardening kit for **CVE-2026-157897** — prototype
pollution in `applyOperations()` of SeaDoc `sdoc-server` through **3.0.11**
(and 2.0.15). Per the NVD record (published 2026-12-22, status "Deferred"):

- CVSS v4 **9.4 CRITICAL** (`AV:N/AC:L/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H`),
  CWE-1321. Note: the alert that triggered this kit said "CVSS 9.9"; the NVD
  record says **9.4**.
- `known_exploited: false`, not in CISA KEV. No public PoC or exploitation
  reports were found as of 2026-12-24.
- Attack surface: authenticated users or **edit-enabled share-link holders**
  send `set_node` / `insert_node` slate operations with polluted paths
  (`__proto__`, `constructor`, `prototype`, non-integer path elements) over
  the socket.io `update-document` message. The NVD description says this
  chains to auth-check bypass, SQL injection via the MySQL layer, and OS
  command execution via Seahub pickle deserialization. The RCE step of the
  chain is from the CVE description only; it was not independently verified.
- **Patch status:** the vendor fix (PR #205, commit `864c159`, merged to
  `2.0` 2026-12-14 and to `main` as `aecce13`) is merged but **no fixed
  release tag exists** — latest tag is still `v3.0.11`. "Patch per vendor
  notes" is not yet actionable via an upgrade. Do not let that turn into
  "no action": use the controls in this kit.

## Who is exposed

- Any deployment running **SeaDoc with sdoc-server ≤ 3.0.11** (also 2.0.15 on
  the 2.0 line). SeaDoc is an **optional** Seafile extension — if you do not
  run it, you are out of scope. Confirm before assuming.
- Highest immediate risk: instances where **edit-enabled share links** exist,
  since a link holder already reaches `applyOperations()`.
- Highest blast radius: instances where sdoc-server shares a host/MySQL
  account with Seahub (the pickle-deserialization endpoint named in the CVE).

## Files

### detection/sigma/
Sigma rules for application/server logs.
- `sdoc_socket_prototype_pollution.yml` — matches socket.io `update-document`
  messages or app logs containing `__proto__` / `constructor` / `prototype`
  path pollution, and (post-patch) the vendor's own rejection log line
  `Rejected unsafe document operations.`
- `sdoc_downstream_chain.yml` — the downstream steps named in the CVE:
  anomalous SQL against SeaDoc/Seafile MySQL tables and unexpected child
  process spawns from Seahub/Seahub-adjacent services (pickle-deser RCE path).

Validate with `sigma check detection/sigma/*.yml` or convert to your SIEM
backend (`sigma convert -t splunk|elastic|sentinel -p ... <rule>.yml`).

### detection/yara/
- `sdoc_prototype_pollution_artifacts.yar` — finds pollution-payload marker
  strings in Node.js process memory / heap snapshots, saved log files and
  request captures, plus the post-patch rejection-log string to confirm
  enforcement is active. Compile/test: `yara -w detection/yara/*.yar <target>`.

### detection/suricata/
- `sdoc_proto_pollution.rules` — HTTP content rules for socket.io
  long-polling `update-document` payloads containing pollution markers
  (raw and URL-encoded). **Limitation:** socket.io traffic that upgrades to
  WebSocket is not inspected by these rules, and HTTPS traffic is opaque —
  host-side Sigma/YARA/hunt detection is the primary layer; the Suricata rules
  are a best-effort network layer for plaintext HTTP long-polling only.
  Validate: `suricata -T -c <config> -S detection/suricata/sdoc_proto_pollution.rules`.

### detection/hunt.md
Hunt queries for the same behavior in Splunk SPL, Microsoft KQL, and plain
grep/jq — including the behavioural fingerprint that works even without IOCs
(non-integer slate path elements; object keys that are not array indices in
`set_node`/`insert_node`; downstream MySQL anomalies and process spawns).

### check_exposure.sh
Read-only exposure check **for this machine only**: finds sdoc-server
installs (Docker containers, common install paths, package.json), compares
the version against the affected range (≤3.0.11 / 2.0.15 affected; **no fixed
release exists**, so any tagged release found is flagged affected), lists
locally listening node/sdoc ports and their bind addresses, and prints a
clear verdict (EXPOSED / LIKELY AFFECTED / NOT DETECTED). Makes no changes.

### mitigate.sh
Hardening / workaround steps from the vendor guidance and investigation,
**DRY-RUN by default** — it prints every change it would make. Only with
`--apply` does it write proposed artifacts (nginx/njs body-inspection rule
snippet, least-privilege MySQL guidance SQL) into `mitigate-output/` inside
this kit folder. It never edits live configs, never restarts services, never
connects to a database. The riskiest exposure (edit-enabled share links) must
be closed manually in Seafile admin/API — the script prints the exact steps.

## Test files

`tests/` contains fake sample log lines, a synthetic "polluted" text file,
and a synthetic socket.io request JSONL sample (all with detection-marker
strings only — no exploit code, no real credentials) used to verify the
Sigma rules, the YARA markers, the grep/jq hunts and the scripts end-to-end
on the lab machine:

- `tests/sample_sdoc_server.log` — fake sdoc-server log lines: polluted
  `update-document` attempts plus the post-patch vendor rejection line.
- `tests/sample_requests.jsonl` — fake socket.io request records (JSONL):
  three with polluted slate paths (`__proto__`, `constructor`, `prototype`)
  and one benign integer-path record.
- `tests/polluted_sample.txt` — synthetic captured request bodies + the
  rejection line, for the YARA rule and grep hunts.

Run `python3 tests/validate_rules.py` to re-run all of this: it checks every
Sigma rule's structure and evaluates each rule against the sample files above
(no sigma/yara backend plugins needed). Exits 0 when everything passes.

## Status / unknowns (as of 2026-12-24)

- No fixed sdoc-server release tag (no 3.0.12, no 2.0.16), no GitHub Security
  Advisory, and the vendor wiki "Security fixes (sdoc-server)" page does not
  cover this CVE yet.
- Unconfirmed whether Seafile 14.0.13/14.0.14 ships a patched sdoc-server.
- No IOCs exist (no payloads, network signatures, or hashes published). All
  detection here is behavioural.
