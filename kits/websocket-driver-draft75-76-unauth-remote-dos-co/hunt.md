# Hunt queries — websocket-driver draft75/76

## Splunk SPL (access/proxy logs)
index=proxy (method=GET OR method=POST) | where match(raw, "(?i)Upgrade:[[:space:]]*websocket") AND NOT match(raw, "(?i)Sec-WebSocket-Version:[[:space:]]*13") | stats count by src, uri, status | sort -count

## Microsoft KQL
CommonSecurityLog | where HttpRequestMethod in ("GET","POST") | where tostring(AdditionalFields) has "Upgrade" | where not tostring(AdditionalFields) has_cs "Sec-WebSocket-Version: 13" | summarize count() by ClientIP, HttpRequestUri

## grep / jq on proxy logs
grep -iE "Upgrade:\s*websocket" /var/log/nginx/access.log | grep -viE "Sec-WebSocket-Version:\s*13" | wc -l
jq -r 'select(.event=="ws.message") | .client + " " + .message_id' app.log | sort | uniq -d

## Correlate
- Draft hit + WebSocket handler crash/restart / 5xx burst => escalate.
- Draft hit with no crash = lead only (old client/scanner).
