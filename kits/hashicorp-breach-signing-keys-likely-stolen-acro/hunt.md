# Hunt queries — HashiCorp CI breach (HCSEC-2026-64)

## Splunk SPL
```
index=ci OR index=git sourcetype=git:audit
(action=push OR action=create_branch OR action=merge)
| stats count by actor, repository, action, _time
| where actor IN ("*automation*","*bot*","*ci*")
| sort -time
```

```
index=ci sourcetype=ci:logs
(message=*secret* OR message=*token* OR message=*API_KEY*)
| where url match="*webhook.site*" OR url match="*lhr.life*" OR url match="*paste*"
```

## Microsoft KQL (Defender / Sentinel)
```
AuditLogs
| where OperationName has_any("Push","CreateBranch","Merge")
| where InitiatedBy has "automation" or InitiatedBy has "bot" or InitiatedBy has "ci"
| summarize count() by InitiatedBy, TargetResources, TimeGenerated
```

## grep / jq on local CI configs
```
grep -R -i -E "secret|token|api_key|password|credential" . --exclude-dir=.git
grep -R -i -E "curl|wget|requests\.|http" . --exclude-dir=.git
find . -name "*.yml" -o -name "*.yaml" -o -name "*.sh" | xargs grep -i -E "env\.|secrets\."
```
