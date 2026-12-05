# Hunt queries — ZDI-CAN-34047 (Quest, AI-found, CVSS 8.8)

No IOCs exist yet (unpatched, unpublished). These are generic exposure/reconnaissance hunts.

**grep (local files/logs):**
```
grep -rni "quest" /etc /usr/local /opt 2>/dev/null
grep -Ei "quest" /var/log/*.log 2>/dev/null | tail -50
```

**jq (JSON logs):**
```
jq 'select(.message|test("quest";"i"))' access.log
```

**Splunk SPL:**
```
index=* (quest OR "ZDI-CAN-34047")
| stats count by host, user, uri_path
| where count > 10
```

**Microsoft KQL (Sentinel):**
```
DeviceNetworkEvents
| where RemotePort in (80,443,8080,8443)
| where RemoteUrl has_any ("quest")
| summarize count() by DeviceName, RemoteIP, RemoteUrl
```

**Exposure check (local):**
```
ss -ltnp | grep -Ei "quest|java|tomcat"
```
