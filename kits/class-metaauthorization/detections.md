# Detections (class-wide behaviour)

## Sigma (pseudo)
```yaml
title: Catalog/Metadata Authorization-Bypass Pattern
logsource: { category: application, product: polaris|catalog|lakehouse }
detection:
  selection:
    message|contains: ["overlap validation", "location overlap", "table rename", "cleanup"]
  condition: selection
level: high
```

## Suricata / hunt
Hunt for HTTP POST/PUT to catalog/meta APIs carrying overlapping-location parameters or namespace-rename attempts from untrusted principals.

## KQL / log query
```
where log_category contains ("catalog","meta") and ("overlap" or "rename" or "cleanup" or "metadata")
| where principal not in authorized_admin_groups
```
