# Class: Restricted-mode / read-only guard bypass (enforcement lives one layer above the effect)

Date: 2026-12-17 · Author: cipher · Status: proactive class note

## The pattern

A system exposes a **restriction** ("read-only mode", "admin paths are blocked",
"tenants can't leave their namespace", "this function isn't allowed") that is
implemented as a **filter or check in front of the operation** — not as a
property of the underlying capability. Every such guard fails the same way when:

1. **A second syntax/path to the same effect exists.** The guard blocks the
   obvious command shape; a rarely-exercised statement variant reaches the
   effect anyway.
   - *Confirmed:* **CVE-2026-154815** (NVD, published 2026-12-17, CWE-863,
     moderate per Apache's own advisory): Apache IoTDB MCP Server 0.3.0–<0.4.0
     "strict read-only mode still lets `SELECT ... INTO` write data." The
     read-only check matched statement shape; `SELECT ... INTO` is a write.
     Fixed in 0.4.0. (lists.apache.org thread snbp40mfjm9joccdw095bhxm8880x66l)
2. **The guard protects a prefix, and an engine feature forwards requests
   past the guarded prefix.**
   - *Confirmed:* **CVE-2026-150752** (NVD, published 2026-12-17, CWE-647,
     critical per Apache's advisory): Apache Jena Fuseki ≤6.3.0 — SPARQL
     `SERVICE` (federated query) operations could bypass restrictions placed on
     administration operations. The guard blocked admin paths; the engine's
     federation feature reaches the same server through another door. Fixed in
     6.4.0. (lists.apache.org thread o60t2v6ch0pklh9shrrzm70lm8wn51vv)
   - Related, same product: **CVE-2026-150738** (NVD, 2026-12-17): a SHACL
     `SERVICE` check bypass in Fuseki 6.3.0 (server-side request pattern).
3. **The guard trusts a caller-asserted identity instead of a proved one.**
   - *Confirmed, same product family as #1:* **CVE-2026-24013** (NVD, 2026-07-06,
     CVSS 9.1, CWE-290): Apache IoTDB 1.3.3–<2.0.8 — Thrift RPC query handlers
     lacked strict `sessionId` validation; a forged sessionId returned query
     results without `openSession` authentication. This is the authn twin of
     the read-only bypass: both are "the trust decision is detached from the
     session that actually proved anything."
4. **The guard enforces at the request layer while the effect happens at the
   resource layer.**
   - *Confirmed:* **CVE-2026-154844** (NVD, 2026-12-17, CVSS 9.0, CWE-93):
     OpenStack Manila <23.0.2 — a crafted IPv6 scope identifier in an access
     rule injects lines into the NFS server's export configuration; the manila-share
     host can end up exporting its entire root filesystem read-write (OSSA-2026-059).
     The validation existed; the effect (writing a config file) happened outside
     any authorization decision.

Historical proof the class is old and recurring (all verified in NVD):

- **CVE-2019-5736** (runc): an attacker in a container could overwrite the host
  runc binary — the container isolation "guard" was defeated by following a
  file-descriptor to the host's copy. The isolation lived in one process's
  assumptions, not in the resource.
- **CVE-2024-21626** (runc, CVSS 8.5): a file descriptor leaked into the
  container escaped the isolation boundary. Same product, second miss — a
  classic "where else does the same pattern live" signal.
- **CVE-2019-10790** (taffydb npm): the query engine's internal index could be
  forged in user input; when the index matched, "the query will ignore other
  query conditions" — a filter that could be bypassed by making the engine
  take a different code path.
- **CVE-2022-41853** (HSQLDB): JDBC "connection risk"/restricted mode did not
  cover `CREATE ALIAS` (CWE-94), fixed by adding a blacklist — the textbook
  blocklist-not-allowlist fix, i.e. the class surviving its own patch.
- **CVE-2026-40914** (Apache Artemis, STOMP): credentials granting only
  consume or send on an address still let the caller augment the routing-type
  the address supports — the permission check covered one axis of the
  operation and not the one that actually reached the effect.
  (Correction 2026-12-18: this entry was previously cited as "CVE-2019-17577,
  ActiveMQ STOMP read-only plugin". Checked against NVD/CNAD, CVE-2019-17577
  is a Dolibarr 10.0.2 XSS in admin/mails.php (CWE-79) and has nothing to do
  with ActiveMQ; no ActiveMQ STOMP read-only-guard CVE appears in NVD. It is
  replaced above with a verified instance.)

## Why more of it is coming

- **Guard-style security is shipping faster than it is being tested.** MCP
  servers, AI agents, graph/SPARQL endpoints, multi-tenant operators and
  "safe mode" features are all new surfaces where vendors promise *restriction*
  ("read-only", "tenant-safe", "admin-blocked") as a feature. Each promise is
  a filter in front of a capability-rich engine. The engines (SQL dialects,
  SPARQL federation, JDBC aliases, container runtimes) all have more doors than
  the guard's author enumerated.
- **AI/agent products multiply the pattern.** An MCP server's read-only mode is
  a guard in front of a database, reached through an LLM that will happily try
  every statement shape until one works. An agent that is told "you may only
  read" is a policy filter in front of tool calls. Expect each of the four
  failure modes above to show up in every agent stack (tool filters, sandbox
  escapes, session/identity confusion between orchestrator and sub-agent).
- **The fix pattern is often blocklists**, which convert one bypass into an
  endless whack-a-mole (HSQLDB is the cautionary tale).

## Variant analysis — where else this design likely lives

| Product / component | Expected gap | Confidence |
|---|---|---|
| Other Apache IoTDB-adjacent tooling (MCP-style servers wrapping time-series DBs) | read-only filters that miss write-shaped statements (`INTO`, `INSERT`, DDL, compaction/flush triggers) | High — same codebase, same pattern class |
| Graph/RDF stores with SPARQL federation (any product embedding Jena, or GraphDB/Virtuoso-style engines) | `SERVICE`/federation forwarding past admin or access guards (CVE-2026-150752 pattern); also guard on one endpoint, engine reachable on another | High for Jena-embedders; Medium elsewhere |
| MCP servers in general (any DB wrapped for agents) | "read-only" tool allowlists enforced per tool-name instead of per effect; tool description lies about effect | High — this is the standard way they're built |
| AI agent frameworks (tool filters, "safe mode", permission prompts) | prompt-level policy enforced in the orchestrator, not in the tool executor; sub-agents inherit weaker policy | High |
| Kubernetes operators with tenant scoping (the Red Hat KMM CVE-2026-155139 pattern: tenant-supplied MachineConfig → cluster-scoped boot config + privileged image; related CVE-2026-133354 OLMv0 role aggregation) | operators that translate tenant resources into cluster-scoped writes without re-checking authority at the resource layer | Medium-High — source-review findings, not exploited in the wild |
| Storage/config-rendering services (NFS export files, HAProxy maps, nginx includes) | any service that renders user-controlled strings into a config file consumed by a privileged daemon (CWE-93 family, CVE-2026-154844 pattern) | High as a class; specific products unconfirmed |
| Container/sandbox runtimes and WASM sandboxes | isolation enforced in the supervisor, defeated by leaked fds, procfs, or helper binaries (runc pattern) | Medium — mature area, but new runtimes keep re-making it |
| Session/identity layers in RPC (IoTDB sessionId pattern) | any service that accepts a client-asserted token/id without binding it to an authenticated session | High — one confirmed instance in July 2026 |

## Early-warning signs to watch

- oss-security / Apache dist-list posts titled "read-only", "bypass of guard",
  "restrictions on ... operations", "Incorrect Authorization" with CWE-863/290/93 —
  three of this week's four confirmations arrived exactly this way (2026-12-16/17).
- Release notes mentioning *new* syntax, federation, or "SELECT INTO"-style
  write-in-read statements; and conversely silent fixes adding deny-lists.
- ZDI upcoming entries for "Security Feature Bypass" in database/graph/MCP-
  adjacent products (e.g. ZDI-26-1275 LiteLLM feature bypass in this cycle).
- Agent/MCP servers whose docs advertise "read-only", "safe mode",
  "tenant-safe" — inventory these before they get a CVE.
- For k8s: operator advisories about cluster-scoped resources being written by
  namespaced controllers.

## What a team should do NOW (before the next CVE in this class)

1. **Inventory every "restriction" feature you ship or run**: read-only modes,
   admin-path guards, tenant scopes, sandbox modes, MCP "read-only" servers.
   For each, ask: *which second syntax/endpoint/identity path reaches the same
   effect, and who tested that?* If the answer is "nobody", treat it as
   unproven until tested.
2. **Move enforcement to the resource layer**: DB grants that make writes
   physically impossible (role without INSERT/DDL rights), read-only mounts,
   least-privilege service accounts, RBAC that binds identity to a proved
   session. A guard you can bypass by syntax is not a control; a grant you
   cannot get around with syntax is.
3. **Test guards adversarially**: for every read-only/restricted claim, run a
   corpus of alternative statement shapes (for SQL: `SELECT ... INTO`,
   `INSERT`, `UPDATE`, `DELETE`, `MERGE`, `CREATE`, `CALL`, comments/encoding
   tricks; for SPARQL: `SERVICE`, `FROM`, update endpoints). Log the results —
   this kit's `check_restricted_mode.py` does exactly this read-only.
4. **Log the effect, not the request**: audit write operations at the storage
   layer (DB audit logs, file integrity on rendered configs) and alert when a
   session flagged read-only produces any write. The Sigma rules here do that.
5. **Segment the guard from the effect**: guard in front of engine is fine;
   guard that *is* the only thing between an untrusted caller and the resource
   is not. Put the DB behind a least-privilege role, NFS behind network
   restrictions independent of the app, operators behind RBAC that denies
   cluster-scope writes to tenant namespaces.
6. **Treat "fixed" deny-lists as temporary**: when a vendor patches with a
   blacklist (HSQLDB-style), plan a re-test and a compensating control.

## Kit contents

- `check_restricted_mode.py` — read-only exposure check: (a) finds local MCP
  client configs and flags servers advertising read-only/safe modes; (b) for a
  user-supplied JDBC URL / HTTP endpoint, probes whether a claimed read-only
  guarantee holds using harmless, *statement-shaped* probes only (it never
  executes a write against a real system — see "Safety" below); (c) optional
  loopback-only service fingerprint. Exit 1 on high findings.
- `detection/sigma_readonly_violation.yml` — Sigma: writes performed under a
  session/principal marked read-only (DB audit logs, generic process audit).
- `detection/yara_restricted_guard.yar` — strings-level: config/manifest
  markers of the "restriction implemented as a filter" pattern for triage.
- `detection/hunt.md` — hunt queries for the same class across logs.

## Safety of this kit (defensive only)

`check_restricted_mode.py` sends **no write statements and no payloads**:
- Config scan reads local files only, never executes anything.
- SQL probes are `EXPLAIN`/`SET ROLE`-style reads or pure syntax-shape checks
  that do not touch a database at all in the default mode; connecting to a DB
  only happens with an explicit `--dsn` flag you point at **your own** system,
  and even then only runs read-only `EXPLAIN`-wrapped probes.
- HTTP probes are single `GET`/`OPTIONS` requests, no bodies.
Never run it against systems you don't own.
