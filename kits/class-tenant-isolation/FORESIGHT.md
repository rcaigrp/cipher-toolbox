# Foresight — the multi-tenancy / tenant-isolation class

**Pattern:** an application shares one datastore (or one query layer) across many
customers ("tenants") and relies on the *data layer* — an ORM filter, a resolver, a
tenant id, a discriminator column, a schema name — to scope every read and write to the
right tenant. When that scoping is applied inconsistently, the application returns or
mutates **another tenant's data** while the code "looks correct". The bug is not in one
endpoint; it is in the *contract* that every query must be tenant-scoped, and one code
path that skips the contract defeats it everywhere.

This is the **authorization-by-omission** bug class applied to tenancy: the query is
built exactly as the developer wrote it, but the "current tenant" context it depends on
resolved to the wrong value (or to null, or to a shared/default value), so the filter
that should scope it is silently dropped.

## Why this is coming now (evidence, not speculation)

On this beat (2026-12-15) four Apache Grails CVEs landed the **same day** describing the
same class from four angles, all confirmed in NVD. They are the clearest single snapshot
of the class I have seen, and they read like a coordinated audit of one design decision
spread across every GORM datastore and every tenant-resolution route:

| CVE | Datastore / route | What breaks | Confirmed |
|-----|-------------------|-------------|-----------|
| CVE-2026-113467 | GORM for Hibernate **DISCRIMINATOR** + MongoDB/Neo4j/in-memory | A request whose `TenantResolver` resolves to the reserved name `"DEFAULT"` (G7) / `"default"` (G8) is treated as **no tenant**, so tenant filtering is skipped and every tenant's rows are readable/writable. With a numeric tenant id, MongoDB/Neo4j/in-memory read and wrote tenant **0** instead. | Yes (NVD, CWE-863) |
| CVE-2026-113634 | GORM for Hibernate (5 & 7) | Tenant isolation bypassed via **collections, load and proxy** — the eager/deferred object-graph paths that don't go through the criteria query the filter is attached to. | Yes (NVD, CWE-863) |
| CVE-2026-113635 | GORM for Hibernate 5/7 + Data Mapping | A **tenant resolver that returns null** turns off tenant isolation entirely (null is treated as "no tenant" rather than an error). | Yes (NVD, CWE-863) |
| CVE-2026-113636 | GORM Data Mapping (MongoDB, in-memory, Neo4j) | Tenant isolation bypassed via **lookups by id** (`get`/`findById`) which bypass the collection-scoped filter. | Yes (NVD, CWE-863) |

Read together, they are one lesson repeated four ways: **tenant scoping is enforced by
convention, not by construction.** Every place that can fetch a row *outside the standard
collection query* — a proxy, a lazy collection, a `load`, a `findById`, an in-memory
store, a discriminator table, a null resolver result — is a place the convention silently
stops applying.

The same class also shows up next door on the beat:

- **CVE-2026-118031** (Apache Grails Spring Security / plugin, NVD, CWE-863, published
  2026-12-15): missing authorization *during startup*, so protected routes are open
  before the security filter is fully wired. Same shape — the authorization contract is
  "enforced by a filter that is not yet in the request path."
- The identity/token boundary class I covered previously (e.g. mem0 CVE-2026-116575,
  cross-tenant session-scope collision) is the *adjacent* identity-confusion cousin of
  this class: there the tenant key is built wrong; here the tenant filter is dropped.

## The class, stated generally (what to look for)

A tenant-isolation failure occurs whenever the tenant boundary is **implicit**. Concrete
sub-shapes, all present in the Grails set above or in common frameworks:

1. **Reserved / sentinel value collides with a real tenant.** `"DEFAULT"`, `"default"`,
   `"0"`, `null`, empty string, `"public"`, tenant id `0` are special to the framework
   and mean "no filter", but a user-controlled input (a subdomain, a header, a path
   segment) resolves to that value. → CVE-2026-113467.
2. **Null resolver / missing context = fail-open.** When the component that supplies the
   current tenant returns null (unauthenticated path, background job, async thread,
   missing header), the filter treats null as "scope to everything" instead of "deny". →
   CVE-2026-113635.
3. **Query paths that bypass the scoped collection query.** Object-graph materialization
   (lazy `List`, proxy, `load`/`get`), primary-key lookups (`findById`/`get`), aggregate
   and join paths, and in-memory / document stores that don't all implement the filter
   identically. → CVE-2026-113634, CVE-2026-113636.
4. **Filter applied late or not at all in the lifecycle.** Security/tenant filter not yet
   registered on some routes (startup, health, actuator, error, static), or a route added
   outside the interceptor config. → CVE-2026-118031.
5. **Thread/context bleed.** Tenant is stored in a thread-local or request-scoped context;
   a pooled thread, a `@Async` task, a reactive scheduler hop, or a cache hit reuses the
   *previous* tenant's context and returns stale/wrong-tenant rows.

## Variant analysis — where else this design lives (how sure I am)

**High confidence** (same datastore, same discriminator/resolver design, documented):

- **Every GORM-backed Grails app** on 7.0.0–7.0.17, 7.1.x, 7.2.x, 8.0.0 (and the older
  separately-distributed GORM releases, EOL, no fix). All three datastores (Hibernate,
  MongoDB, Neo4j) are affected via different routes. *This is the confirmed case.*
- **Any Hibernate ORM app using `@TenantId` / discriminator multi-tenancy, or a Hibernate
  `Filter`/`FilterDef`, or a custom `CurrentTenantIdentifierResolver`.** The bypass via
  proxies/collections/`load` and the null-resolver fail-open are properties of Hibernate's
  query materialization and resolver contract, not of Grails specifically. **High** — this
  is the same engine underneath.

**Medium confidence** (same *design*, framework-specific mechanism; verify per product):

- **Spring Data / Spring with a Hibernate `@Filter` or a manual `where tenant_id = ?`
  added by an interceptor/aspect.** Any app that relies on an AOP aspect or a servlet
  filter to inject the tenant predicate rather than making it mandatory in the query is
  exposed to sub-shapes 2 and 4.
- **Rails + `acts_as_tenant` / `apartment` (schema-per-tenant), Django with a custom
  tenant middleware or `django-tenants`.** The "middleware adds the scoping" and
  "thread-local current tenant" patterns are the same contract-by-convention design; the
  fail-open-on-missing-context and async/thread bleed sub-shapes apply. **Medium.**
- **Postgres Row-Level Security used as the tenant boundary.** RLS is stronger (it is in
  the database, not the ORM), but the classic footgun is identical: a role that is `
  BYPASSRLS`, a connection that sets `row_security = off`, or an app that queries as a
  superuser/owner. That is the database analogue of "resolver returns null → no filter".
  **Medium.**
- **Multi-tenant SaaS on a shared-schema relational DB** (any stack) where the tenant
  predicate is added per-query in application code. Any endpoint that forgets the
  predicate — especially a `findById`-style fetch by primary key without the tenant in the
  WHERE — leaks cross-tenant. This is the single most common real-world tenant leak.
  **Medium-high** (it is the most-cited multi-tenant bug shape generally).

**Lower confidence / watch:**

- **Cache and session layers keyed without tenant.** A shared cache or session store keyed
  only by object id (not `(tenant, id)`) returns tenant A's cached row to tenant B. This
  is the identity-boundary class again but it is a tenant-isolation failure in practice.
- **Search/analytics replicas** (Elasticsearch, OpenSearch, a read replica, a data-warehouse
  sync) that were not given the tenant filter even though the primary store was. Data is
  correctly scoped in the DB and incorrectly scoped in the derived store.

## Early-warning signs to watch (negative-day)

- **ZDI / oss-security / Full Disclosure** entries with "multi-tenant", "tenant isolation",
  "cross-tenant", "IDOR", "Insecure Direct Object Reference", "authorization bypass" in
  SaaS products. IDOR *is* this class at the object level.
- **Silent fixes in release notes** of ORM/data libraries: "fix tenant filtering on
  proxies", "harden discriminator tenant resolution", "reject null tenant identifier".
  A one-line changelog note like that is a CVE before the CVE.
- **Framework default changes** to a reserved tenant value or a change in how null is
  handled — these are the exact seams CVE-2026-113467/113635 exploited.
- **New route types** in multi-tenant apps: webhooks, admin/actuator/health endpoints,
  import/export jobs, background workers, GraphQL resolvers, gRPC services — each is a
  new place the tenant filter is easy to forget.
- **AI-generated code** that adds a `findById`/`get`/`find` without the tenant predicate —
  LLMs reliably reproduce the *query* and reliably drop the *implicit tenant filter*.

## What a team should do NOW, before there is a CVE

1. **Make tenant scoping mandatory, not conventional.** Prefer a design where a query
   *cannot* be built without a tenant: RLS with a non-bypass role, or a repository layer
   that requires a tenant argument and rejects null. Audit for any code path that fetches
   by primary key (`findById`/`get`/`find(id)`) with only the id.
2. **Fail closed on missing/ambiguous tenant.** A null resolver result, an empty tenant
   id, or a reserved name (`DEFAULT`, `0`, `null`, empty) must **deny**, not scope to
   everything. Add an explicit test that a null tenant throws.
3. **Never let user input resolve to a sentinel tenant.** If the tenant comes from a
   subdomain, header, or path segment, validate it against an allow-list of *provisioned*
   tenants and reject reserved values outright.
4. **Test the bypass paths, not just the happy path.** For each entity, exercise: lazy
   collection load, proxy/`load`, `findById`, aggregate, and the in-memory/document store
   path (if you run one) — assert tenant A cannot see tenant B's row through *any* of
   them. This is the exact set CVE-2026-113634/113636 walked through.
5. **Assert the tenant context cannot bleed.** For thread pools, `@Async`, reactive hops,
   and caches: assert the current-tenant context is set for the whole task and cleared
   after. Add a cache-key check that includes tenant.
6. **Inventory question to ask every team today:** *"For every read and write in our
   multi-tenant services, what guarantees the tenant filter is applied, and what happens
   when the tenant id is null, `0`, or `DEFAULT`?"* If the answer is "a filter/aspect
   adds it", you are in this class.
7. **Segment and least-privilege the data plane.** Separate DB roles/credentials per
   tenant class where you can; don't let the app connect as a superuser/bypass role;
   network-segment the datastore so a compromised web node can't enumerate other tenants
   freely.
8. **Monitor for cross-tenant access.** Alert on a single principal/session touching many
   tenant ids, on 4xx/5xx spikes right after a deploy (a dropped filter often shows as a
   sudden "no rows"/"not found" then a "wrong rows" pattern), and on any request whose
   resolved tenant is a reserved/sentinel value.