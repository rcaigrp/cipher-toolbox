# RLS/DLS bypass — class-wide detections
#
# These rules catch the BEHAVIOUR of a row/document-level-security bypass, not one CVE:
#   1. Reads on a "secondary path" (gap fill, lookup join, transform, PIT/scroll, migration)
#      against data that row-level policies are supposed to cover.
#   2. Saved-object config changes that drop security headers/roles (policy-drop class).
#   3. Result-set size anomalies for low-privilege users (the outcome of any bypass).
#
# Tune field names to your pipeline. Sources: Elasticsearch audit/access logs, generic
# analytics-engine query audit logs (Pinot broker audit, ClickHouse query_log, Superset audit),
# and SIEM ingest of engine config-change events.

## Sigma: Elasticsearch — transform/pipeline created or migrated without security headers
title: Analytics saved-object change drops security context
id: 8f2f6d21-0001-4000-8000-000000000001
status: stable
description: >
  Detects changes to transforms, pipelines, or saved-search configurations that remove or fail
  to carry security headers / roles. This is the CVE-2026-139851 behaviour class: an automatic
  migration or edit drops stored security headers so subsequent source reads run without the
  original user's document-level restrictions.
logsource:
  product: elasticsearch
  service: audit
detection:
  selection_change:
    event.category: configuration
    event.action|startswith: 'transform'
    event.type: 'change'
  security_context_present_before:
    elasticsearch.transform.config.securityHeaders|exists: true
  security_context_missing_after:
    elasticsearch.transform.config.securityHeaders|exists: false
  condition: selection_change and security_context_present_before and security_context_missing_after
falsepositives:
  - Legitimate redesign of a transform that intentionally becomes unfiltered (require change ticket).
level: high

## Sigma: Elasticsearch — Point-in-Time reader used across indexes not authorized together
title: PIT/scroll reader spans indexes outside one authorization context
id: 8f2f6d21-0002-4000-8000-000000000002
status: stable
description: >
  Detects Point-in-Time or scroll readers whose reader context and requested shard/index set do
  not belong to the same authorization context — the CVE-2026-141150 behaviour class (crafted
  PIT id combining an authorized shard with another index's reader context).
logsource:
  product: elasticsearch
  service: access
detection:
  selection_reader:
    event.action|contains:
      - 'open_point_in_time'
      - 'read_next'
      - 'scroll'
  mismatch:
    elasticsearch.pit.index_context|not_contains: elasticsearch.pit.requested_index
  condition: selection_reader and mismatch
falsepositives:
  - Cross-index search APIs that legitimately fan out; correlate with user role.
level: high

## Sigma (generic engine audit): query on a secondary path against RLS-protected table
title: Row-policy-protected table read via secondary query path
id: 8f2f6d21-0003-4000-8000-000000000003
status: stable
description: >
  Generic detection for analytics engines that log query path/context. Fires when a query
  against a table covered by a row-level policy arrives on a path that historically skips
  policy attachment (gap fill, lookup join, cache fill, transform, migration, export,
  federated/remote read). The Pinot CVE-2026-140125/140126 class.
logsource:
  product: analytics-engine
  service: query-audit
detection:
  protected_table:
    table.name|in:
      - "{{ RLS_PROTECTED_TABLES }}"   # populate from your policy inventory
  secondary_path:
    query.path|contains:
      - 'GAPFILL'
      - 'LOOKUP_JOIN'
      - 'CACHE_FILL'
      - 'TRANSFORM'
      - 'MIGRATION'
      - 'EXPORT'
      - 'REMOTE'
      - 'FEDERATED'
  no_policy_context:
    query.row_policy_attached: false
  condition: protected_table and secondary_path and no_policy_context
falsepositives:
  - Engines that legitimately do not attach policies on internal maintenance reads (verify per engine).
level: critical

## Sigma: result-set anomaly for a low-privilege principal
title: Low-privilege principal reads far more rows than baseline
id: 8f2f6d21-0004-4000-8000-000000000004
status: stable
description: >
  Behavioural catch-all: any RLS/DLS bypass ends in a low-privilege user seeing more data.
  Compare per-user rows-read against a 30-day baseline; alert on large deviation.
logsource:
  product: analytics-engine
  service: query-audit
detection:
  selection:
    event.action: 'query'
    user.privilege_level: 'low'
  threshold:
    query.rows_returned|gte: 100000
  baseline_exceeded:
    query.rows_returned|>user.rows_read_30d_mean * 10
  condition: selection and threshold and baseline_exceeded
falsepositives:
  - Batch jobs mislabelled as low-privilege; exclude known service accounts.
level: medium

## Suricata: Elasticsearch PIT-open requests with suspiciously long identifiers
# (defensive egress/ingress visibility; does not attempt exploitation)
alert http any any -> $ELASTIC_HOSTS any ( \
    flow:to_server,established; \
    http.method; content:"POST"; \
    http.uri; content:"_search/point_in_time"; \
    http.uri; content:"?"; distance:0; within:200; \
    pcre:"/point_in_time\/[A-Za-z0-9_-]{400,}/U"; \
    sid:2026121901; rev:1; \
    metadata: description "Oversized PIT id — possible crafted-handle RLS bypass attempt (CVE-2026-141150 class)"; )

## Hunt queries

### Elasticsearch — find transforms whose stored config lacks security headers
GET _transform/_stats
# Then for each transform:
GET _transform/<name>/_config
# Flag: config.security_headers absent while the transform's source index is in an
# DLS-protected role's allowed index set. Diff against pre-migration snapshot.

### Elasticsearch — list PITs older than their intended TTL
GET _nodes/hot_threads   # plus audit-log query:
#   event.action:open_point_in_time AND now - timestamp > max_expected_ttl
# Any PIT surviving a permission change on its source index should be closed.

### Pinot / generic — find lookup-join and gap-fill queries touching policy tables
SELECT queryType, tableName, user, rowCount
FROM query_audit_log
WHERE tableName IN (<RLS_PROTECTED_TABLES>)
  AND queryType IN ('GAPFILL','LOOKUP_JOIN','MULTI_STAGE')
  AND rowPolicyAttached = false
ORDER BY rowCount DESC;

### Superset — find charts/datasets with sqlExpression containing sub-selects
# (CVE-2025-48912 class: user SQL fragments that could nest outside the RLS parse)
SELECT dashboard_title, slice_name, params
FROM slices
WHERE params LIKE '%"sqlExpression"%'
  AND (params LIKE '%select%' OR params LIKE '%union%' OR params LIKE '%(%);%');

### PostgreSQL — RLS tables reachable via views owned by superuser/owner
SELECT c.relname AS view, n.nspname AS schema, p.relname AS base_table
FROM pg_rewrite r
JOIN pg_class c ON c.oid = r.ev_class
JOIN pg_class p ON p.oid = r.ev_class
JOIN pg_namespace n ON n.oid = c.relnamespace
JOIN pg_class base ON base.oid = r.ev_class
WHERE base.relrowsecurity = true;
# Any VIEW over an RLS table that is SECURITY DEFINER or owned by the table owner
# is a known bypass route; re-create as SECURITY INVOKER.
