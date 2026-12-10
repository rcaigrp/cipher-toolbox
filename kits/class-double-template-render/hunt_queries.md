# Hunt Queries: Double Template Rendering / Second-Pass Injection

Detection strings (`{{`, `{%`, `dag_run.conf`) below are pure hunt patterns.
Baseline before alerting — legitimate pipelines occasionally pass templated strings.

---

## 1. Splunk SPL — Airflow webserver access logs (dagRuns POSTs containing `{{`)

If a proxy captures request bodies (e.g. nginx `$request_body` mapped to a
`post_body` field):

```spl
index=proxy sourcetype=nginx:access http_method=POST uri_path="*/dagRuns"
  (post_body="*{{*" OR post_body="*{%*")
| eval has_dag_run_ref = if(match(post_body, "dag_run\.conf"), "yes", "no")
| table _time clientip uri has_dag_run_ref post_body
| where has_dag_run_ref="yes"
```

Broader sweep — any API POST carrying delimiters:

```spl
index=proxy http_method=POST uri="*/api/v1/*" (post_body="*{{*" OR post_body="*{%*")
| stats count by clientip uri post_body
| sort -count
```

Access-log-only fallback (no body capture — endpoint + known-bad UA/path only):

```spl
index=webserver sourcetype=airflow:api
  (uri="*/api/v1/dags/*/dagRuns*") ("{{" OR "{%" OR "dag_run.conf")
| table _time clientip uri raw
| sort -_time
```

## 2. Elasticsearch / KQL — same signal

KQL:

```
http.request.method == "POST" and
http.request.uri.path contains "/dagRuns" and
(http.request.body contains "{{" or http.request.body contains "{%")
```

Elastic query DSL (webserver logs with `url.path` and a captured body field):

```json
{
  "query": {
    "bool": {
      "must": [
        { "match": { "http.request.method": "POST" } },
        { "wildcard": { "url.path": "*/dagRuns" } }
      ],
      "should": [
        { "wildcard": { "request_body": "*{{*" } },
        { "wildcard": { "request_body": "*{%*" } },
        { "wildcard": { "request_body": "*dag_run.conf*" } }
      ],
      "minimum_should_match": 1
    }
  }
}
```

n8n process-log equivalent (heuristic — pair expression syntax with an
external-input node; expect high false positives, use for triage):

```
source: n8n AND ("{{" OR "{%" OR "$json[") AND (webhook OR executeExpression)
```

## 3. psql — Airflow metadata DB: dag_run.conf containing delimiters

The authoritative check: conf is persisted in the metadata DB, so you can find
delimiters here even if webserver logs were not captured.

Whole-conf sweep:

```sql
SELECT dr.dag_id,
       dr.run_id,
       dr.execution_date,
       dr.external_trigger,
       dr.conf
FROM   dag_run dr
WHERE  dr.conf::text LIKE '%{{%'
    OR dr.conf::text ILIKE '%dag_run.conf%'
ORDER  BY dr.execution_date DESC;
```

Focused variant — individual conf *keys/values* that look templated (catches
shapes like `{"table_id": "{{ ... }}"}` used in second-pass probes):

```sql
SELECT dr.dag_id,
       dr.run_id,
       kv.key   AS conf_key,
       kv.value AS conf_value
FROM   dag_run dr,
       LATERAL jsonb_each_text(dr.conf::jsonb) AS kv
WHERE  kv.value LIKE '%{{%'
   OR  kv.value LIKE '%{%'
ORDER  BY dr.execution_date DESC;
```

Task-log variant (Airflow's `log` table — if conf or rendered values were
echoed into task logs):

```sql
SELECT l.dag_id, l.task_id, l.event, l.owner, l.when, l.log
FROM   log l
WHERE  (l.log LIKE '%{{%' OR l.log LIKE '%{%')
  AND  l.log LIKE '%dagRuns%'
ORDER  BY l.when DESC
LIMIT  200;
```

> Note: `{%` also matches literal percent-brace text; in conf values that is
> already unusual, so keep it and triage. Run as a read-only metadata DB user;
> set `statement_timeout` if the `log` table is large.

## 4. Local grep (mirrors check_exposure.sh check d)

```bash
grep -nE '(POST.*dagRuns|dagRuns.*POST).*(\{\{|\{%)' /var/log/airflow/webserver.log
```

This is the exact pattern `check_exposure.sh` uses, validated by
`tests/test_checks.sh`.

---

*All queries are read-only.*