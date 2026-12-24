# Hunt queries: GORM multi-tenant isolation bypasses
# CVE-2026-113467 / -113634 / -113635 / -113636 (Apache Grails GORM)

No IoCs exist for this issue (application-logic flaw, not malware). These
queries look for the *request and data patterns* the flaws require, so you can
tell whether anyone already tried — or succeeded — before you patch.

Adapt field names (`cs-host`, `cs-uri`, `user`, etc.) to your log pipeline.

## 1. Web/HTTP access logs — DEFAULT / dot-less Host header probes (113467)

### Splunk SPL
```spl
index=web sourcetype=*access*
(host="default" OR host="DEFAULT*" OR host="default.*")
| stats count min(_time) as first_seen max(_time) as last_seen
  by src_ip host cs_uri stcs-uri-method dest
| sort -count
```
Simpler, if `cs-host` is your field:
```spl
index=web (cs_host IN ("default","DEFAULT") OR cs_host="default.*" OR NOT like(cs_host,"%.%"))
| stats count by src_ip, cs_host, cs_uri
```

### Microsoft KQL (Sentinel / Log Analytics, AppRequestWS or WAF tables)
```kql
AppRequestWS
| where TimeGenerated > ago(30d)
| where Host !contains "." or Host has_prefix "default." or Host =~ "default"
| summarize Requests=count(), First=min(TimeGenerated), Last=max(TimeGenerated)
    by ClientIP, Host, Url, Method
| order by Requests desc
```

### Plain grep/jq on nginx JSON access logs
```sh
# Host is "default" (any case), starts with "default.", or has no dot:
jq -r 'select((.host | ascii_downcase | startswith("default.")) or
              (.host | ascii_downcase == "default") or
              ((.host | test("\\.")) | not))
       | [.time_local, .remote_addr, .host, .method, .request] | @tsv' access.log
```

## 2. Anonymous state-changing requests (113635)

A `TenantResolver` that reads the tenant from the logged-in user returns null
for anonymous requests; in affected versions that disabled tenant filtering
instead of rejecting the request. Hunt for unauthenticated writes:

### Splunk SPL
```spl
index=web method IN (POST,PUT,PATCH,DELETE)
  (user_agent="*" AND auth_userid="") AND NOT uri IN ("/health","/actuator/*")
| stats count by src_ip, uri, method
| where count > 0
```

### Microsoft KQL
```kql
AppRequestWS
| where TimeGenerated > ago(14d)
| where ResultType == 0 and RequestMethod in ("POST","PUT","PATCH","DELETE")
| where tostring(ClientUser) == ""
| summarize count() by ClientIP, Url
```

## 3. Cross-tenant data audit (113634 / 113636) — per-schema, not generic

The tenant discriminator column is app-specific, so this must be run per
schema. Templates (SQL — run read-only, on a replica where possible):

```sql
-- Find records whose tenant discriminator does not match any tenant the
-- acting/owning user should have. Replace table/column names.
SELECT r.id, r.tenant_id, r.created_by, r.created_at
FROM   <tenant_discriminated_table> r
JOIN   app_user u ON u.id = r.created_by
WHERE  r.tenant_id <> u.tenant_id;

-- Records created/updated in the window when the flaw could have been
-- exercised (before your patch date), grouped by tenant:
SELECT tenant_id, count(*) AS rows_written,
       min(created_at) AS first_row, max(created_at) AS last_row
FROM   <tenant_discriminated_table>
WHERE  created_at BETWEEN '<vuln_start>' AND '<patch_deployed>'
GROUP  BY tenant_id
HAVING count(*) > 0;
```

### grep/jq on a JSON application audit log
```sh
# Every domain-object access event where record tenant != acting tenant:
jq -r 'select(.event=="grails-domain-access" and .record_tenant != .user_tenant)
       | [.ts, .user_id, .record_id, .user_tenant, .record_tenant] | @tsv' audit.log
```

## 4. Post-patch verification: canary-tenant test

After upgrading to 7.0.18 / 7.1.8 / 7.2.5 / 8.0.1, confirm isolation on your
own app (defensive test on infrastructure you control):

1. Seed a **canary tenant** (tenant A) with a low-privilege user, and a second
   tenant (tenant B) holding a canary record with a known id.
2. As tenant A's user, attempt against tenant B:
   - **(a)** a request with `Host: DEFAULT.<yourdomain>` (and `default.` in Grails 8),
   - **(b)** an anonymous request (no session) to a create endpoint,
   - **(c)** a direct-by-id GET/PUT to the canary record's id.
3. **Expected after patch:** all three are rejected (403/404 or filtered to
   tenant A's own data). The canary record in tenant B is unchanged (check
   `updated_at`).
4. Also verify normal tenant-A traffic still works (no over-blocking) and that
   any proxy/WAF staging rules from `mitigate.py` don't break legitimate hosts.
5. Record the result in your change log; re-run after every Grails upgrade.

## 5. What "no hits" means

No hits on (1)/(2) is *weak* evidence of no targeting: the flaw needs no PoC
to trigger and attackers may vary the Host casing or use IP-literal hosts.
Absence of anomalous rows in (3) before your patch date is the stronger check.
