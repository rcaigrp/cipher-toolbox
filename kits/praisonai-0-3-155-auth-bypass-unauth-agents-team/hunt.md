# Hunt queries — PraisonAI auth bypass

## Splunk SPL
```
index=web | search uri="/agents*" OR uri="/teams*" OR uri="/sessions*" OR uri="/run*" | stats count by clientip, uri, status | where status>=200 AND status<400
```

## Microsoft KQL
```
UrlAccessEvents
| where ActionType == "Success"
| where Url has "/agents" or Url has "/teams" or Url has "/sessions" or Url has "/run"
| where not (Url has "/api/")
| project Timestamp, RemoteIP, Url, ActionType
```

## Plain grep/jq (access logs)
```bash
grep -Ei '"(GET|POST) [^"]*/(agents|teams|sessions|run)([? ]|$)' /var/log/nginx/access.log | grep -v /api/
# jq for JSON logs
jq -r 'select(.path|test("/(agents|teams|sessions|run)(/|$)")) | .client_ip, .path, .status' access.json
```

## What to look for
- 200/201 responses to unprefixed routes on hosts where AUTH_ENFORCE=true.
- Requests lacking Authorization/API-key headers hitting unprefixed routes.
- Same client hitting all four unprefixed routes in a short window.
