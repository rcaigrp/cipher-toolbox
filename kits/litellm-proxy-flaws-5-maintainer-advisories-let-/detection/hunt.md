# Hunt queries — LiteLLM proxy, Dec 18 2026 maintainer advisories

Threat: five BerriAI advisories (GHSA-6g5v-v6mm-qqfv 9.9, GHSA-pr9m-xfj5-j534 9.8,
GHSA-w3rf-r5cc-8jcg 8.8, GHSA-9wxp-g93x-vmcv 8.2, GHSA-p8hg-wgxh-3m7x 7.5) — admin
takeover from any valid virtual key, and reading provider/master keys from the proxy
process env. No IOC list was published with the advisories; these queries target the
**behaviour** the chain leaves in logs, DB and network.

Run against: LiteLLM proxy application logs (JSON), the reverse-proxy/WAF access logs
in front of it, the LiteLLM database (usually Postgres), and egress firewall/proxy logs.
Field names vary by collector — adapt as noted.

---

## 1. Splunk SPL

### 1.1 Mixed-case / form Content-Type on JSON API routes (GHSA-6g5v-v6mm-qqfv signal)
```spl
index=proxy sourcetype=access_combined
  (uri_path="/v1/chat/completions" OR uri_path="/v1/embeddings" OR uri_path="/v1/responses"
   OR uri_path="/v1/key*" OR uri_path="/v1/user*" OR uri_path="/v1/spend*"
   OR uri_path="/v1/guardrails*" OR uri_path="/v1/model*")
  (content_type="*form-urlencoded*" OR content_type="*multipart/form-data*")
| eval odd_case=if(match(content_type,"[A-Z]"),1,0)
| stats count min(_time) as first max(_time) as last values(clientip) as ips values(content_type) as ct by uri_path
| sort - odd_case, count
```
`odd_case=1` rows (mixed-case form CT, e.g. `Application/X-Www-Form-Urlencoded`) are the
strongest signal — treat as active exploitation attempts on unpatched versions.

### 1.2 New / changed proxy_admin users (chain step 2)
```spl
index=litellm sourcetype=litellm:proxy
  ("proxy_admin" AND ("user/new" OR "new_user" OR "role" OR "update user"))
| table _time user actor email role src_ip
| sort -_time
```
Every hit must map to a human change record. No record ⇒ incident.

### 1.3 Virtual keys minted outside change process
```spl
index=litellm ("key/generate" OR "generated key" OR "key/update")
| rex field=_raw "created_by[=\":]+(?<creator>[^\",}]+)"
| search creator!="*" OR creator IN ("unknown","admin-api")
| stats count values(key_alias) as aliases values(creator) as creators by user src_ip
```

### 1.4 custom_code guardrail registered at runtime (chain step 3 = RCE step)
```spl
index=litellm ("custom_code" OR "register_guardrail" OR "guardrails/register")
NOT ("config reload" OR bootstrap)
| table _time actor user src_ip guardrail_name message
```

### 1.5 Spend forge: 401 burst then ledger write / budget_exceeded (GHSA-9wxp-g93x-vmcv)
```spl
(index=litellm status=401) OR (index=litellm ("spend update" OR "budget_exceeded" OR max_budget))
| bucket _time span=5m
| stats dc(eval(if(status=401,1,null()))) as auth401
        sum(eval(if(like(message,"%budget_exceeded%"),1,0))) as budget_err
        sum(eval(if(like(message,"%spend%update%"),1,0))) as ledger_writes by _time src_ip
| where auth401 > 20 AND (budget_err > 0 OR ledger_writes > 0)
```

### 1.6 Unauth spend-log injection attempts (GHSA-pr9m-xfj5-j534 / GHSA-w3rf-r5cc-8jcg)
```spl
index=proxy (uri_path="/v1/spend/*" OR uri_path="/v1/global/spend" OR uri_path="/v1/key/generate")
  (raw_query="*union*select*" OR raw_query="*pg_sleep*" OR raw_query="*information_schema*" OR raw_query="*--*")
| table _time src_ip uri_path http_method raw_query status
```

## 2. Microsoft KQL

### 2.1 Admin user creation (Azure Table / App Insights style)
```kql
AppRequests
| where TimeGenerated > ago(14d)
| where Url has_any ("/v1/user/new", "/v1/user/update", "/user/new")
| where RequestBody has "proxy_admin"
| project TimeGenerated, CallerIpAddress, Url, RequestBody, StatusCode
```

### 2.2 Form Content-Type on JSON routes
```kql
AppRequests
| where TimeGenerated > ago(7d)
| where Url has_any ("/v1/chat/completions", "/v1/key", "/v1/spend", "/v1/guardrails")
| where ContentType has "urlencoded" or ContentType has "multipart/form-data"
| project TimeGenerated, CallerIpAddress, Url, ContentType, StatusCode
```

### 2.3 Guardrail + key events timeline for a suspect host
```kql
let t = datetime(2026-12-18);
AppRequests
| where TimeGenerated > t
| where Url has_any ("guardrails", "key/generate", "user/new", "spend/logs")
| summarize hits=count() by bin(TimeGenerated, 5m), Url, CallerIpAddress
| sort by TimeGenerated asc
```
Chain pattern to look for: spend-log hit → user/new → key/generate → guardrails register,
all within minutes, from one IP.

## 3. Plain grep / jq (proxy log file or container stdout)

```bash
# mixed-case form content-type on API paths
grep -EiP '"(content[-_]?type)":\s*"[^"]*(?=[^"]*[A-Z])[^"]*(form-urlencoded|multipart)' proxy.log

# any form CT on JSON routes (broader)
jq -r 'select(.path | test("^/v1/(chat|embeddings|responses|key|user|spend|guardrails|model)"))
       | select(.content_type // "" | test("form-(url)?encoded|multipart"; "i"))
       | [.time, .client_ip, .path, .content_type] | @tsv' proxy.log

# admin/key/guardrail events
jq -r 'select(.path | test("/(user/new|key/generate|guardrails|spend/logs)"))
       | [.time, .client_ip, .path, (.status_code // .status)] | @tsv' proxy.log

# budget_exceeded storms (GHSA-9wxp-g93x-vmcv availability hit)
grep -c 'budget_exceeded' proxy.log
grep 'budget_exceeded' proxy.log | head

# 401 bursts
awk '/ 401 /{c[$0 ~ /v1\// ? "api" : "other"]++} END{for (k in c) print k, c[k]}' proxy.log
```

## 4. Database checks (LiteLLM DB, read-only)

```sql
-- users with admin role created recently (adjust column/table to your schema)
SELECT user_id, user_email, role, created_at
FROM "USER"
WHERE role = 'proxy_admin'
ORDER BY created_at DESC;

-- virtual keys created recently, especially by the admin accounts above
SELECT key_alias, key_name, user_id, created_at, sso_user_id
FROM "LiteLLM_VerificationToken"
ORDER BY created_at DESC
LIMIT 50;

-- spend rows with unauthenticated/odd origins around the incident window
SELECT request_id, api_key, start_time, end_time, spend, total_tokens
FROM "LiteLLM_SpendLogs"
WHERE start_time BETWEEN '2026-12-18' AND now()
ORDER BY start_time DESC
LIMIT 200;
```
Compare `created_at` of admin users/keys/guardrails against your change management.
Anything unaccounted for ⇒ rotate everything (master key, DB creds, SALT_KEY, all
provider keys) and rebuild from a clean image if the version was < 1.108.21/1.111.1.

## 5. What "good" looks like after remediation
- Zero mixed-case form Content-Type events (or all mapped to known bad scanners, blocked).
- No proxy_admin / virtual-key / guardrail creations without a matching ticket.
- No 401-burst → ledger-write sequences; no unexplained budget_exceeded storms.
- LiteLLM ≥ 1.108.33 / 1.112.9 / 1.113.7 / 1.114.1 everywhere; enterprise images
  ≥ v1.108.23-lts-enterprise.1 / v1.112.1-enterprise.1.