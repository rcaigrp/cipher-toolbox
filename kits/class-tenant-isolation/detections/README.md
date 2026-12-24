# Detection rules — tenant-isolation class (behaviour-based, not CVE-specific)

These catch the *behaviour* of a tenant-isolation failure after it happens: a principal
touching other tenants' data, or a request resolving to a reserved/sentinel tenant. They
do not depend on any single CVE.

Files:
- `sigma-tenant-isolation.yml` — Sigma rules for application/DB audit logs.
- `suricata-tenant-sentinel.rules` — Suricata rules for tenant-sentinel / cross-tenant HTTP.
- `hunt-queries.md` — manual hunt queries (SQL + log) to find latent exposure.

## What we are hunting for

1. **Cross-tenant data access:** one authenticated principal (session/user/API key) reads
   or writes rows belonging to tenant ids it is not entitled to. In an audit log this
   looks like a single principal id associated with many distinct tenant ids in a short
   window, or a "not found" then "wrong rows" pattern after a deploy.
2. **Reserved/sentinel tenant in the request path:** a request whose resolved tenant is
   `DEFAULT`, `default`, `0`, `null`, or empty — the exact seam CVE-2026-113467/113635
   exploited. Normal traffic never resolves to these.
3. **Missing-tenant fail-open:** a query executed with no tenant predicate at all (null
   tenant) against a multi-tenant table — should never happen if the layer fails closed.

Tune thresholds to your baseline. A single principal legitimately touching several tenants
(service accounts, support tools, admin) should be allow-listed by principal, not by rule.