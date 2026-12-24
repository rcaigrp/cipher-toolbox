# Kit: Apache Grails GORM multi-tenant isolation bypasses (fail-open tenant filtering)

**CVEs:** CVE-2026-113467, CVE-2026-113634, CVE-2026-113635, CVE-2026-113636
(NVD records exist, published 2026-12-15, status "Received", no CVSS scores assigned yet, none in CISA KEV.
Advisories: oss-sec posts 2026/q4/1178–1181. Advisory mirror: GHSA-qwhw-r35h-ccc5, unreviewed.)

This is **Apache Grails' GORM** (Grails Object Relational Mapping, the Hibernate/Mongo/Neo4j data layer),
**not** Go's GORM ORM library.

## What it is

Four flaws in GORM DISCRIMINATOR multi-tenancy that all fail open — the tenant filter is disabled,
skipped or mis-resolved instead of denying:

| CVE | Sev (advisory) | CWE | Summary |
|---|---|---|---|
| CVE-2026-113467 | important | CWE-863 | Tenant id resolving to `"DEFAULT"` (Grails 7) / `"default"` (Grails 8) is treated as "no tenant" → tenant filtering off. Remotely reachable via `DEFAULT.example.com` Host header or a dot-less hostname with `SubDomainTenantResolver`. Can also create/move records into other tenants where the app binds request data to a multi-tenant domain object. In 8.0.0-M6→8.0.0 with numeric tenant ids, Mongo/Neo4j/in-memory hit tenant 0. |
| CVE-2026-113634 | moderate | CWE-863 | Hibernate only: tenant filter not applied via lazy-loaded collections, `load`/proxy by id, joins after `Tenants.withoutId`, criteria queries on non-multi-tenant entities (Hibernate 5), many-to-many collections. |
| CVE-2026-113635 | important | CWE-863 | `TenantResolver` returning **null** (typical anonymous request where tenant comes from logged-in user) not treated as missing tenant → **unauthenticated** record creation in any tenant; cross-tenant reads on Mongo/Neo4j/in-memory 8.0.0-M6→8.0.0. |
| CVE-2026-113636 | important | CWE-639 | `get`/`read`/`exists`/`load`/`proxy` by id in GORM for MongoDB, in-memory datastore (and Neo4j in 8.0.0-M6→8.0.0) look up instances without tenant scoping → cross-tenant reads, writes, deletes. Hibernate not affected. |

**Affected:** Apache Grails 7.0.0–7.0.17, 7.1.0-RC1–7.1.7, 7.2.0–7.2.4, 8.0.0-M1–8.0.0, plus standalone
GORM-for-Hibernate / GORM-for-MongoDB releases (EOL, also affected, will not be fixed).
**Fixed in:** Grails **7.0.18, 7.1.8, 7.2.5, 8.0.1** (per advisory — verify availability at upgrade time).

**Bug class:** "sentinel value / null treated as no-filter" in an authorization path. The same design
mistake is endemic in multi-tenant ORM filter code: reserved words (`default`, `all`, `null`) colliding
with real tenant keys, resolvers returning null for anonymous users, ORM filters that silently skip when
tenant context is unset. Defense for the class: **deny-by-default tenant context** (request must carry an
explicit, validated tenant or queries fail) plus DB-level RLS where available.

**Status:** no public PoC found as of 2026-12-15 (unconfirmed off-index); no known exploitation; no IoCs
(application-logic flaw, not malware). 113467 and 113635 are remotely triggerable from a plain HTTP
request (hostname choice, or anonymous request) with no credentials — treat as urgent for internet-facing
multi-tenant Grails apps on DISCRIMINATOR tenancy.

## Files

- `check_exposure.py` — read-only check of THIS machine: finds Grails apps / GORM artifacts on disk,
  compares versions against the affected range, flags risky tenant config (`SubDomainTenantResolver`,
  `DiscriminatorTenants`, custom `TenantResolver`), lists listening services. Prints a verdict.
- `mitigate.py` — hardening / workaround steps, **DRY-RUN by default**; `--apply` writes proposed files
  into a staging directory (never edits your live app in place). Bumps Grails version in a copied
  build file, and writes deny-by-default tenant-config and reverse-proxy snippets.
- `detection/sigma/` — Sigma rules for web/audit logs (default-tenant Host header, anonymous
  cross-tenant writes, id-based cross-tenant access).
- `detection/yara/` — YARA rules to **inventory affected GORM artifacts and risky tenant config** in
  files/deployed archives (identification aid, not exploitation detection).
- `detection/suricata/` — Suricata rules for HTTP Host-header anomalies (`DEFAULT.*`, dot-less hosts).
  Noisy by design; tune with thresholds before enabling.
- `hunt.md` — Splunk SPL, Microsoft KQL, and grep/jq hunt queries, incl. post-patch canary-tenant
  verification SQL templates.
- `tests/` — fixture apps + `run_tests.sh` to exercise the scripts and validate the rules locally.

## Who is exposed

Any Apache Grails app using DISCRIMINATOR multi-tenancy (Hibernate 5/7, MongoDB, Neo4j, or the in-memory
datastore) on the affected versions. Highest risk: apps that resolve tenant from the request hostname
(`SubDomainTenantResolver`) or from the logged-in user (null for anonymous requests), and apps that bind
request data directly to multi-tenant domain objects. Standalone GORM lines are EOL and will not be fixed —
migrate to a supported Grails line.

## How to use

1. Run `python3 check_exposure.py` (optionally `--search-path /srv /var/www` to widen the scan). Read-only.
2. Review `detection/` rules; deploy the ones matching your log pipeline (see each file's header).
3. Run `hunt.md` queries against web/audit logs to see if the anomaly patterns already occurred.
4. Run `python3 mitigate.py` (dry-run) then `--apply` to stage the fix files.
5. **Upgrade to 7.0.18 / 7.1.8 / 7.2.5 / 8.0.1** — the scripts stage and detect; only the upgrade fixes it.
6. After patching, run the canary-tenant test (see `hunt.md`, "Post-patch verification") against your own
   app to verify isolation: seed a low-privilege tenant, then check reads/writes into a second tenant are
   denied via (a) `DEFAULT.<yourdomain>` Host header, (b) an anonymous request, (c) a direct-by-id GET.

Defensive only: everything here inspects your own machine, your own logs, and your own app config.
