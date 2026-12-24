# Hunt queries - Kargo CRM SQL injection family
# CVE-2026-19235 (unauthenticated SQLi, 03.045 .. < 04.0268)
# CVE-2026-19236 (authenticated SQLi -> command execution, .. < 04.0266)
#
# The advisories do not name the vulnerable endpoints or parameters, and no
# public PoC/IOCs were confirmed. These queries are generic hunting guides for
# your web/DB/host logs. Replace `kargo.example.com` and field names with yours.

## Splunk SPL

### 1. Pre-auth SQLi probes (CVE-2026-19235): SQLi-looking requests from sources
###    that have NOT authenticated in the previous 24h.
```spl
index=web sourcetype=*access* host="kargo*"
(uri_query="*UNION*SELECT*" OR uri_query="*'%27--*" OR uri_query="*OR%201%3D1*"
 OR uri_query="*SLEEP(*" OR uri_query="*WAITFOR*DELAY*" OR uri_query="*xp_cmdshell*"
 OR uri_query="*information_schema*")
[ | inputlookup kargo_authed_sources.csv ]
| stats count min(_time) as first max(_time) as last values(uri) as uris by src_ip, user_agent
| where like(src_ip, "10.%") OR isnotnull(src_ip)
| sort -count
```
(Without an authed-source lookup: drop the subsearch and triage manually; pre-auth
= requests to /login or unauthenticated paths carrying the SQLi patterns above.)

### 2. DB error burst right after a probe (same source, 5-minute window).
```spl
(index=web OR index=db) host="kargo*"
("Unclosed quotation mark" OR "SQLSTATE" OR "quoted string not properly terminated"
 OR "ODBC SQL Server Driver")
| bin _time span=5m | stats count by _time, src_ip | where count > 3
```

### 3. Time-based blind SQLi signature: repeated identical requests with growing
###    response times from one source.
```spl
index=web host="kargo*" uri_query="*SLEEP(*" OR uri_query="*WAITFOR*DELAY*"
| eval rt=round(response_time,1)
| stats dc(uri_query) as probes, max(rt) as max_rt, values(uri_query) as q by src_ip
| where probes > 5
```

### 4. Post-SQLi host compromise (CVE-2026-19236): shell spawned by web/DB service.
```spl
index=windows sourcype=WinEventLog:Sysmon EventCode=1
(ParentImage="*\\sqlservr.exe" OR ParentImage="*\\w3wp.exe" OR ParentImage="*\\httpd.exe")
(Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\certutil.exe" OR Image="*\\bitsadmin.exe")
| table _time Computer ParentImage Image CommandLine User
```

### 5. MSSQL xp_cmdshell execution evidence (if DB audit is on).
```spl
index=db_audit sourcype=*mssql* "xp_cmdshell"
| table _time user_name database_name text
```

## Microsoft KQL (Defender for Endpoint / Sentinel)

### 6. Shell or LOLBin spawned by database/web service process.
```kql
DeviceProcessEvents
| where FileName in ~ ("cmd.exe","powershell.exe","pwsh.exe","certutil.exe","bitsadmin.exe","mshta.exe","curl.exe","wget.exe")
| where InitiatingProcessFileName in ~ ("sqlservr.exe","w3wp.exe","httpd.exe","nginx.exe","php-cgi.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, FolderPath, ProcessCommandLine, AccountName
```

### 7. SQLi probes reaching a Kargo CRM host (Sentinel, web table).
```kql
Url
| where Host contains "kargo"
| where Query contains "UNION" or Query contains "SLEEP(" or Query contains "WAITFOR"
     or Query contains "xp_cmdshell" or Query has_prefix "'--"
| summarize Probes=count(), First=min(TimeGenerated), Last=max(TimeGenerated) by RemoteIP, Url, UserAgent
| order by Probes desc
```

### 8. New service / scheduled task created by the web service account (persistence).
```kql
DeviceEvents
| where ActionType in ("NewService", "ScheduledTaskCreated")
| where InitiatingProcessFolderPath has_any ("w3wp.exe", "sqlservr.exe", "httpd.exe")
| project Timestamp, DeviceName, ActionType, InitiatingProcessFolderPath, FileName
```

## Plain grep / jq (single host, no SIEM)

### 9. Quick pass over nginx/apache access logs.
```bash
grep -Ei "UNION.{0,16}SELECT|%27--|OR%201%3D1|SLEEP\(|WAITFOR%20DELAY|xp_cmdshell|information_schema" \
  /var/log/nginx/access.log* | awk '{print $1}' | sort | uniq -c | sort -rn | head
```

### 10. JSON access logs (jq), top offending sources.
```bash
jq -r 'select((.uri // .request_uri // "") | test("UNION|SLEEP\\(|WAITFOR|xp_cmdshell|information_schema|%27--"; "i"))
       | [.remote_addr, .method, .uri, .status] | @tsv' \
  /var/log/nginx/json-access.log 2>/dev/null | cut -f1 | sort | uniq -c | sort -rn | head
```

### 11. Host process check: shells whose parent is a web/DB service.
```bash
for p in $(pgrep -f 'cmd|powershell|sh$|bash$'); do
  ppid=$(ps -o ppid= -p "$p" | tr -d ' ')
  pcmd=$(ps -o args= -p "$ppid" 2>/dev/null)
  case "$pcmd" in *sqlservr*|*w3wp*|*httpd*|*nginx*|*mysqld*|*postgres*) echo "SUSPICIOUS: $ppid($pcmd) -> $p";; esac
done
```

## What "good" looks like after patching to 04.0268+
- Queries 1-3 return only authorized scanner traffic.
- Query 4/6/8 empty for the Kargo CRM host over 30 days.
- If any of these fired BEFORE the patch date, assume compromise of that instance:
  rotate credentials, review DB audit logs, re-image if host-level execution is found.
