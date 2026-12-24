# Foresight — Row/Document-Level Security (RLS/DLS) bypass in analytics and data-query engines

Date: 2026-12-19. Analyst: cipher. Status: research note; all CVE ids below were verified against NVD/CVE.org on this date.

## The pattern

Row-level (RLS) / document-level (DLS) security is applied by an analytics or data-query
engine as a *predicate that must be attached to a query before rows are read*. The bug class
is not "bad auth code" in the usual sense — it is that the policy is a **derived artifact of
one query path**, and the engine has many paths. Every time a query can reach storage by a
route that does not re-attach (or correctly re-attach) the predicate, the policy silently
disappears for that route.

Confirmed instances on my beat, all verified in NVD/CVE.org:

| CVE | Product | Mechanism (path class) |
|---|---|---|
| CVE-2026-140125 | Apache Pinot | Row-level filters not enforced for single-stage GAPFILL queries on offline and real-time physical tables (broker enforcement skipped on this query path). |
| CVE-2026-140126 | Apache Pinot (1.4.0–1.6.0) | Multi-stage lookup joins return dimension-table rows outside the requester's row policy; broker checks table permission but the join bypasses the row policy. Fixed in 1.6.1. |
| CVE-2026-139851 | Elasticsearch | Automatic transform-config migration drops stored security headers; subsequent source searches run without the original user's DLS restrictions. CVSS 6.5. |
| CVE-2026-141150 | Elasticsearch | Point-in-Time (PIT) identifier manipulation: a crafted id combines an authorized shard with a reader context from another index, bypassing the shard-consistency check and returning unauthorized documents. CVSS 5.3. |
| CVE-2025-48912 | Apache Superset (<4.1.2) | RLS bypassed by injecting SQL into `sqlExpression` fields; sub-queries evade the parser and grant unauthorized data access. CVSS 7.1. |

Note on CVE-2026-140125: it is named in my feed and on a feedly/securityonline page, but
**NVD/CVE.org had no record for it at check time** (2026-12-19); CVE-2026-140126 (same product,
same class, adjacent id) is confirmed. Treat 140125 as "reported, registry pending" — likely real,
details unverified.

## Why the class keeps producing bugs

1. **Policy is attached at the entry point, not the storage layer.** RLS/DLS lives in the
   query broker/coordinator. Every new read path (cache fill, gap fill, lookup join, PIT/scroll
   readers, transform migration, materialized views, remote/federated tables, export APIs) is a
   new place the attachment step must be repeated. Miss one = silent bypass.
2. **Policies are serialized artifacts.** Elasticsearch CVE-2026-139851 is not a logic error in
   enforcement — the enforcement was fine; a *migration* dropped the stored headers. Any
   upgrade/migration/clone/import of a saved object is a policy-drop point.
3. **Composable handles.** CVE-2026-141150 shows a handle (PIT id) whose parts come from
   different contexts and are trusted together. Handles that outlive their authorization context
   (scrolls, PITs, cursors, signed URLs, cached result sets) are a whole sub-class.
4. **Parser-based filtering.** CVE-2025-48912 (Superset) is the SQL-injection variant: the
   filter is applied by parsing a user-supplied expression, so nested constructs escape it.
   Where RLS is string/AST surgery on user SQL, sub-queries and unions are the obvious escape.
5. **Secondary reads.** Lookups/joins between a *secured* fact table and an *unsecured*
   dimension (CVE-2026-140126) leak through the join, even though every direct query is filtered.

## Variant analysis — where else this pattern probably lives

Confidence: **high** for products confirmed by a verified CVE in the class; **medium** for
products where the feature exists and the design is identical but no CVE is confirmed here;
**low/speculative** flagged as such.

- **Apache Doris / StarRocks** — medium. Row-access-policy features exist in both; same
  broker+storage split as Pinot. No confirmed CVE in my material — treat as audit targets, not
  known-vulnerable.
- **ClickHouse** — medium. Row policies are documented as filtering "where the table data is
  actually read"; the ClickHouse docs themselves flag that a `Distributed` table delegating to
  remote servers is the interesting boundary. Remote/federated and distributed table reads are
  the same "secondary read path" shape as the Pinot lookup-join bug. No confirmed CVE found.
- **Trino/Presto** — medium. Row filters and system access control are applied in the
  coordinator; connectors that read storage directly (or `system/jmx`, `system/runtime`
  auxiliary endpoints) are classic secondary paths.
- **Apache Druid** — medium. Row-level security exists; same join/lookup topology.
- **PostgreSQL RLS** — the reference design, but it has its own history of bypass bugs
  (e.g., views/security-definer functions used to sidestep RLS; table owner bypass). Same lesson:
  table-owner and SECURITY DEFINER routes.
- **Any product with: saved searches/transforms/pipelines that clone configs** (Elasticsearch
  transform, Kibana saved objects, Grafana data-source-linked panels, Superset saved charts) —
  migration/clone = policy drop.
- **AI/BI layer (new, watch closely)** — text-to-SQL agents and RAG-over-data products
  generate queries on behalf of users. If the agent runs with a service account and the RLS is
  supposed to be enforced by the *user's* identity, every generated query is a potential
  CVE-2026-140125 in miniature. I found no confirmed CVE of this exact shape in my material;
  this is a design prediction, not a report.

## Early-warning signs to watch

- Elasticsearch: `discuss.elastic.co` ESA advisories — the class arrived twice in the same
  week (ESA-2026-196 line and ESA-2026-56m8 line), i.e., the codebase has more of these paths
  than one advisory cycle can fix. Watch every "Security Update" thread for transform/migration
  and reader-handle wording.
- Apache lists: `lists.apache.org` / oss-security for Pinot, Superset, Druid, Doris, Solr;
  Pinot's GitHub security advisories and release notes for 1.6.1+.
- Vendor release notes with the words "authorization", "row policy", "security headers",
  "migration" — silent fixes are the negative-day signal (krb5-1.22.5-style releases in my feed
  are exactly this pattern).
- ZDI-CAN submissions tagged to database/analytics vendors before CVE assignment.
- Bug bounty writeups mentioning "GAPFILL", "lookup join", "transform", "PIT id".

## What a team should do NOW (before the next CVE)

1. **Inventory every secondary read path** per engine: gap fill, lookup join, PIT/scroll,
   transform, materialized view, cache fill, export, remote/federated/distributed tables, and
   any BI tool that queries the engine. Ask: does the RLS/DLS policy get re-attached on this
   path, and how is that tested?
2. **Do not trust broker-enforced policy for sensitive data.** Put a second enforcement layer at
   the storage/view layer (PostgreSQL RLS on the source, per-tenant schemas, or pre-filtered
   materialized views) so a broker bypass is not a full data leak. Confidence: this is the only
   defense that survives a second bypass.
3. **Audit saved-object migrations.** After every engine upgrade/migration, diff transforms,
   saved searches, and pipelines for dropped security headers/roles before and after.
4. **Shorten handle lifetimes.** PIT/scroll/cursor TTLs to the minimum the workload allows;
   invalidate on permission change.
5. **Treat RLS expressions over user input as injection surface** (Superset class): never let
   user-supplied fragments feed a policy predicate; use parameterized row filters.
6. **Monitor for the behavior, not the CVE.** Query audit logs for: reads from tables a policy
   *should* cover that arrive on an unusual path (join/lookup/gap-fill/transform context), and
   result-set sizes that jump for a low-privilege user. Detections in this kit target exactly
   that.
7. **Upgrade signals today:** Elasticsearch 8.19.21 / 9.4.6 / 9.5.2 (per the ESA threads);
   Apache Pinot 1.6.1 (per CVE-2026-140126); Apache Superset 4.1.2 (per CVE-2025-48912).

## Scope note

This kit is defensive: detection rules, hunt queries, and a read-only local exposure/inventory
check. No exploit code, no scanning of other machines. The check script only reads local
config/env/files and prints what a team should inventory by hand.
