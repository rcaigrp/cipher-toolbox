# Hunt queries — Ivanti ITSM deserialization RCE (CVE-2026-126124) and companion SQLi

Nothing here is a published IOC: no vendor or community indicator set existed for
CVE-2026-126124 at kit creation time (2026-12-09). These are behaviour-based hunt
areas. Treat every hit as "investigate", not "confirmed compromise".

## 1. Splunk SPL — deserialization markers in web/proxy logs

```spl
index=proxy OR index=web sourcetype=*access*
  (uri="*/service/*" OR uri="*/itium/*")
  ( "rO0AB" OR "ObjectInputStream" OR "java.lang.ProcessBuilder"
    OR "java.lang.Runtime" OR "commons-collections" OR "ysoserial" )
| stats count min(_time) as first max(_time) as last
    by src_ip dest cs_method uri status
| sort - count
```

## 2. Splunk SPL — suspicious child processes from the ITSM tier (EDR / Sysmon-Linux / auditd)

```spl
index=endpoint (Image="*\\bin\\sh" OR Image="*\\bin\\bash" OR Image="*/bin/dash"
        OR Image="*/usr/bin/python3" OR Image="*/usr/bin/perl"
        OR Image="*/usr/bin/curl" OR Image="*/usr/bin/wget")
  (ParentImage="*ivanti*" OR ParentImage="*itsm*" OR ParentImage="*tomcat*" OR ParentImage="*java*")
| stats count values(ParentImage) as parents by host Image user
| sort - count
```

## 3. Splunk SPL — SQLi probing against ITSM endpoints (CVE-2026-126125/126126/126127)

```spl
index=proxy sourcetype=*access* uri="*/service/*"
  ( "UNION SELECT" OR "SLEEP(" OR "WAITFOR DELAY" OR "xp_cmdshell"
    OR "' OR " OR "\" OR " )
| stats count by src_ip uri status
| sort - count
```

## 4. Microsoft KQL — Windows ITSM server (Event 4688 process creation)

```kql
DeviceProcessEvents
| where FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "bash", "sh", "wscript.exe", "cscript.exe", "curl.exe", "wget")
| where InitiatingProcessFolderPath has_any ("ivanti", "itsm", "tomcat", "java")
| project Timestamp, DeviceName, AccountName, FileName, FolderPath, InitiatingProcessFolderPath, ProcessCommandLine
| order by Timestamp desc
```

## 5. Microsoft KQL — outbound connections from the app tier (Event 5156 / network)

```kql
DeviceNetworkEvents
| where InitiatingProcessFolderPath has_any ("ivanti", "itsm", "tomcat", "java")
| where RemoteIP !in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")
| summarize Connections = count() by DeviceName, RemoteIP, RemotePort, InitiatingProcessFolderPath
| top 50 by Connections desc
```

## 6. Plain grep / jq over raw access logs

```bash
# Java serialization magic (raw or base64) and gadget class names in requests:
zgrep -hiE 'rO0AB|ObjectInputStream|ProcessBuilder|Runtime\.getRuntime|commons-collections|ysoserial' \
    /var/log/httpd/access_log* /var/log/nginx/access.log* 2>/dev/null | head -50

# JSON access logs (jq), e.g. nginx JSON or proxy structured logs:
jq -r 'select(.uri != null) | select(.uri | test("/service/|/itium/"))
       | select((.query // "" | test("rO0AB|UNION SELECT|SLEEP\\(")) or
                (.body  // "" | test("ProcessBuilder|ObjectInputStream")))
       | [.time, .remote_addr, .method, .uri, .status] | @tsv' access.log.jsonl 2>/dev/null | head -50

# Who is talking to the ITSM port right now, and from where (this host only):
ss -tnp state established '( sport = :8080 or sport = :8443 )' 2>/dev/null
```

## 7. What a hit means

- **Section 1/4/6 hits**: possible unauthenticated deserialization attempts. Check
  the ITSM server for unexpected child processes (section 2) and outbound connections
  (section 5) in the same window. Patch status is the real control: 2026.3.1.3 or the
  Nov 2026 Security Patch.
- **Section 3 hits**: authenticated SQLi probing — review account activity and DB
  audit logs for the same source accounts.
- No confirmed exploitation or public PoC was established in the evidence reviewed
  on 2026-12-09 (Ivanti reported no customer exploitation; NVD shows no KEV listing
  for the companion CVEs). Re-check CISA KEV and the vendor advisory for updates.
