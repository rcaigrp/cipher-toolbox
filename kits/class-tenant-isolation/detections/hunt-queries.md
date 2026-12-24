# Hunt queries — tenant-isolation class (find LATENT exposure before it is exploited)

These are for the data team / app team to run against your own multi-tenant store and
audit logs. Read-only SELECTs and log queries. They look for the *conditions* that make
the class exploitable, and for evidence it has already happened.

## A. Data layer — find rows reachable without a tenant filter

### A1. Primary-key fetches that ignore tenant (the classic leak)
If your schema has a tenant column, find queries/code paths that fetch by id alone.
At the DB level, look for rows whose (tenant_id, id) is queried by id only:

```sql
-- Does any table have a tenant column but rows that are globally unique by id?
-- (Informational: confirms the table IS multi-tenant and id-only fetches are risky.)
SELECT table_name, column_name
FROM information_schema.columns
WHERE column_name IN ('tenant_id','tenant','org_id','account_id','workspace_id');
```

Then in application code, grep for id-only fetches (see check_exposure.py TIA-002):
`findById(id)`, `get(Class, id)`, `load(...)`, `WHERE id = ?` with no `AND tenant_id = ?`.

### A2. Reserved / sentinel tenant values present in data or config
```sql
-- Any tenant literally named DEFAULT/default/system/public, or numeric tenant 0?
SELECT DISTINCT tenant_id FROM your_tenant_table
WHERE lower(CAST(tenant_id AS text)) IN ('default','0','system','public','null','');
```
If a real tenant can be named `DEFAULT`/`0`, CVE-2026-113467's exact precondition exists.

### A3. Rows with NULL tenant in a table that is supposed to be scoped
```sql
SELECT COUNT(*) FROM your_multi_tenant_table WHERE tenant_id IS NULL;
```
A nonzero count means the fail-open path (CVE-2026-113635) already has somewhere to land.

## B. Audit / access logs — evidence of cross-tenant access

### B1. One principal, many tenants (the behavioural detector)
```
-- Adapt to your log schema. principal = user/session/apikey; tenant = resolved tenant.
principal | stats dc(tenant) as distinct_tenants values(tenant) by principal
          | where distinct_tenants > 20
          | sort -distinct_tenants
```
Legit multi-tenant service accounts should be allow-listed; everything else is a lead.

### B2. Requests resolving to a sentinel tenant
```
-- Any request whose resolved tenant is DEFAULT/default/0/null/empty.
tenant IN ("DEFAULT","default","0","null","") AND authenticated = true
```
Normal traffic should never produce this. A hit is either a bug or an attacker probing.

### B3. "Not found" -> "wrong rows" pattern after a deploy
A dropped tenant filter often shows first as a spike of 404/empty results (the filter
removed too much or the cache missed), then as unexpected 200s with other tenants' data.
```
-- Window around your last deploy: look for a sudden change in 4xx rate then 200 rate
-- on tenant-scoped endpoints.
endpoint =~ "/api/(v\d+/)?(orgs?|tenants?|accounts?|workspace)/"
| bucket _time span=5m
| stats count by _time, status
```

## C. Cache / session layer

### C1. Cache keys without a tenant discriminator
Grep the cache-write code for keys built from object id only (no tenant):
`cache.set(obj.id, ...)`, `redis hset <object_id>`, `@Cacheable` without tenant in the key.
Any such key can return tenant A's cached row to tenant B on a collision.

## D. Coverage gaps

### D1. Derived stores that were never given the filter
List every store that holds tenant data (primary DB, read replica, Elasticsearch/OpenSearch,
data-warehouse sync, analytics, search index) and confirm EACH has a tenant predicate.
A filter on the primary DB but not on the search index is a live cross-tenant leak.

### D2. Routes outside the tenant interceptor
Enumerate all routes and confirm each passes through the tenant-scoping filter:
webhooks, actuator/health, error pages, import/export jobs, background workers, GraphQL,
gRPC. Any route added outside the interceptor config is unscoped (CVE-2026-118031 shape).