# Hunt queries — CVE-2026-77624 (Kargo generic `/v1beta1/resources` privilege escalation)

All queries assume your Kubernetes **audit log** is in your SIEM, with fields mapped roughly as
`verb`, `user.username`, `objectRef.resource`, `objectRef.namespace`, `objectRef.name`,
`annotations`, `responseStatus.code`. Adjust field names to your pipeline. The three signals, in
priority order:

1. **RBAC writes performed by the Kargo API server identity** (the CVE's core: server writes on
   behalf of a requester).
2. **ServiceAccount claim annotations** (`rbac.kargo.akuity.io/claim.*`) written outside Kargo admin activity.
3. **Unannotated RBAC objects** in Kargo-managed namespaces (generic path bypasses the
   manageable-annotation gate).

## Splunk SPL

### 1. RBAC writes by the Kargo server identity
```spl
index=k8s-audit sourcetype=kube:audit
(verb=create OR verb=update OR verb=patch)
(objectRef.resource=roles OR objectRef.resource=rolebindings OR objectRef.resource=serviceaccounts
 OR objectRef.resource=clusterroles OR objectRef.resource=clusterrolebindings)
(user.username="*kargo-api-server*" OR user.username="system:serviceaccount:kargo:*")
| table _time, user.username, verb, objectRef.resource, objectRef.name, objectRef.namespace, sourceIPs
| sort -_time
```

### 2. Claim-annotation writes
```spl
index=k8s-audit sourcetype=kube:audit
objectRef.resource=serviceaccounts (verb=create OR verb=update OR verb=patch)
"rbac.kargo.akuity.io/claim"
| table _time, user.username, verb, objectRef.name, objectRef.namespace, annotations
| sort -_time
```

### 3. Who reached the generic endpoint (from Kargo API access logs or ingress logs)
```spl
index=kargo-api OR index=ingress
("POST /v1beta1/resources" OR "PUT /v1beta1/resources")
| stats count min(_time) as first max(_time) as last by user, src_ip, uri
| sort -count
```
Then join against your Kargo RBAC grants: anyone hitting this endpoint whose only Kargo grant is
delegated RBAC-management is your exposure list.

### 4. Roll-up: every RBAC change in Kargo project namespaces, last 30 days (audit baseline)
```spl
index=k8s-audit sourcetype=kube:audit
(verb=create OR verb=update OR verb=patch OR verb=delete)
objectRef.resource IN (roles rolebindings serviceaccounts clusterroles clusterrolebindings)
objectRef.namespace="<kargo-project-namespace>"
| stats count values(verb) as verbs by objectRef.resource, objectRef.name, user.username
| sort -count
```
Anything in this list you cannot attribute to a reviewed change is your investigation set.

## Microsoft Sentinel / KQL

### 1. RBAC writes by the Kargo server identity
```kql
KubeAudit_CL
| where Verb in ("create","update","patch")
| where ObjectRef_resource in ("roles","rolebindings","serviceaccounts","clusterroles","clusterrolebindings")
| where User_username has "kargo-api-server" or User_username startswith "system:serviceaccount:kargo:"
| project TimeGenerated, User_username, Verb, ObjectRef_resource, ObjectRef_name, ObjectRef_namespace, SourceIPs
| order by TimeGenerated desc
```

### 2. Claim-annotation writes
```kql
KubeAudit_CL
| where Verb in ("create","update","patch")
| where ObjectRef_resource == "serviceaccounts"
| where Annotations has "rbac.kargo.akuity.io/claim"
| project TimeGenerated, User_username, ObjectRef_name, ObjectRef_namespace, Annotations
```

### 3. Generic endpoint calls from non-admin identities (Kargo API / ingress logs)
```kql
KargoApiAccess_CL
| where (HttpMethod == "POST" or HttpMethod == "PUT")
| where RequestPath has "/v1beta1/resources"
| summarize Calls=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by User, CallerIP, RequestPath
| order by Calls desc
```

## grep / jq (audit log files, single node or exported bundles)

### RBAC writes by Kargo server identity
```bash
# `// ""` guards: audit lines with a missing objectRef/user (truncated or
# non-RBAC events) are skipped instead of aborting jq mid-file.
jq -c 'select(((.verb=="create" or .verb=="update" or .verb=="patch"))
  and ((.objectRef.resource // "")|test("^(roles|rolebindings|serviceaccounts|clusterroles|clusterrolebindings)$"))
  and (((.user.username // "")|test("kargo-api-server|system:serviceaccount:kargo:"))))' audit.log
```

### Claim-annotation writes
```bash
grep -h 'rbac.kargo.akuity.io/claim' audit.log | jq -c 'select(.verb|test("create|update|patch"))'
```

### Live cluster sweep (read-only, run against each Kargo-managed cluster)
```bash
# Every RoleBinding/ClusterRoleBinding with a wildcard grant:
kubectl get clusterrolebindings,rolebindings -A -o json | jq -r '
  .items[] | select(.rules // [] | any((.verbs // []) | index("*")) or ((.resources // []) | index("*")))
  | [.kind, .metadata.namespace // "-", .metadata.name,
     ((.roleRef.kind // "?") + "/" + (.roleRef.name // "?"))] | @tsv'

# Every ServiceAccount carrying a Kargo claim annotation:
kubectl get serviceaccounts -A -o json | jq -r '
  .items[] | . as $sa | (.metadata.annotations // {}) | to_entries[]
  | select(.key | startswith("rbac.kargo.akuity.io/claim"))
  | [$sa.metadata.namespace, $sa.metadata.name, .key, .value] | @tsv'

# When were they last touched? (audit is the only source for who wrote them — kubectl can't tell you that.)
```

## Bug-class variant hunting (zero-day mindset)

The flaw pattern: **coarse kind-level permission check on a generic write endpoint, executed with
the server's own privileged credentials.** Look for the same shape:

- **Other Kargo generic/CRUD-proxy APIs** that accept arbitrary manifests and write cluster-scoped
  objects with server credentials — stages, promotions, warehouses, credential sets. Test each:
  does its authorization evaluate the *requester's* effective permissions on the *exact* objects it
  will write, or a coarse verb on the kind? If the latter, it is a variant of this CVE.
- **Every "apply any manifest" API** in Kargo-adjacent tooling (GitOps controllers, internal
  deploy platforms, CI tooling with cluster credentials): same question — server identity or
  requester identity?
- **Class-wide defenses that work even if you miss a variant:**
  1. Never let an API server hold write rights to RBAC objects it can be induced to write on a
     user's behalf; use pre-admission validation (OPA Gatekeeper/Kyverno/constraint templates) to
     deny `roles`/`rolebindings`/`clusterroles` writes except from a named admin controller
     identity. This kills the whole class, patch or no patch.
  2. Audit-log alerting on *any* RBAC write where the audit user ≠ the originating user
     (impersonation/`ActAs` chains are the general form of "server writes for a requester").
  3. Segment the Kargo API: only the admin group may reach the generic resource endpoints
     (`mitigate.sh` prints the snippets).
  4. Least privilege on Kargo's own service account: review what it can write cluster-wide; trim
     to what reconciliation actually needs.
