# Hunt queries — restricted-mode guard bypass class

Goal: find the *behaviour* (an effect that crosses a claimed restriction)
rather than one CVE's signature. Adapt table/field names to your stack.

## 1. Writes under a read-only session (the IoTDB-MCP / Fuseki behaviour)

```sql
-- DB audit: any write-shaped statement from a principal labelled read-only
SELECT ts, session_id, user, statement
FROM db_audit
WHERE (upper(statement) LIKE '%INTO%'
       OR upper(statement) LIKE '%INSERT%'
       OR upper(statement) LIKE '%UPDATE%'
       OR upper(statement) LIKE '%DELETE%'
       OR upper(statement) LIKE '%CREATE%'
       OR upper(statement) LIKE '%GRANT%')
  AND (lower(user) LIKE '%readonly%' OR lower(user) LIKE '%reader%'
       OR lower(user) LIKE '%mcp%'   OR lower(user) LIKE '%guest%')
  AND ts >= now() - interval '7' day;
```

## 2. Federation / secondary-endpoint reach (the Fuseki SERVICE behaviour)

```sql
-- Any query that references a remote or admin endpoint from a
-- non-admin principal: SERVICE forwards, LINK/URL functions, etc.
SELECT ts, user, statement
FROM db_audit
WHERE (upper(statement) LIKE '%SERVICE <%')
   OR (upper(statement) LIKE '%SERVICE %' AND upper(statement) LIKE '%ADMIN%')
  AND user NOT IN (<admin principals>)
  AND ts >= now() - interval '7' day;
```

## 3. Authenticated-less sessions answering queries (the IoTDB sessionId behaviour)

```text
# App/access logs: responses to query RPCs from sessions that never logged in.
# Hunt for: openSession absent but executeQuery present for same session id,
# or a session id used by >1 source IP, or sessionId format anomalies.
grep -E 'executeQuery|executeQueryStatement' app.log | \
  awk '{print $sessionIdField}' | sort | uniq -c | sort -rn | head
# Then for the top ids: did an openSession/login event ever exist for them?
```

## 4. Config-rendering injection (the Manila CVE-2026-154844 behaviour)

```bash
# On NFS/share servers: exports file lines that do not match the expected
# template (extra colons, whitespace-injected paths, non-approved clients).
grep -vE '^/[a-zA-Z0-9/_.-]+\s+<approved-client-cidrs>\(.*\)' /var/lib/nfs/etab
# On any host where an app renders user input into a privileged daemon's
# config (haproxy maps, nginx includes, sudoers.d): diff current vs. last
# known-good and alert on new lines containing ':' or newlines-in-values.
```

## 5. Tenant-scope crossings by operators (the KMM CVE-2026-155139 behaviour)

```promql
# Kubernetes audit: namespaced-role principals writing cluster-scoped or
# boot-config resources.
sum by (user, resource) (rate(apiserver_request_total{
  verb=~"create|update|patch",
  resource=~"bootmoduleconfig|machineconfig|clusterrole.*|nodes",
  verb!~"get|list|watch"}[1h])) > 0
# Then join against the RBAC that granted it (CVE-2026-133354 aggregation).
```

## 6. Inventory sweep (proactive, no logs needed)

Run the kit's YARA rule over installed agent/MCP packages and operator bundles:

```bash
yara -r detection/yara_restricted_guard.yar \
  ~/.config /opt /usr/local/lib/python3*/site-packages 2>/dev/null
```

Every hit is a component that *promises* a restriction. For each, test the
restriction with `check_restricted_mode.py` against your own instance before
trusting it.
