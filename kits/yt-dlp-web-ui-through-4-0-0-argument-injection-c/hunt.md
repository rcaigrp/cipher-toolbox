# Hunt queries — CVE-2026-147524 (yt-dlp-web-ui argument injection, <= 4.0.0)

Field names differ between your log sources. Adapt `cs-uri-stem`, `cs-method`,
`cs-uri-query`, `Image`, `ParentImage` etc. to your schema. Every hit below is a
**lead**, not proof: legitimate use of the web UI hits the same endpoint.

---

## 1. Splunk SPL

### 1a. Any request to the affected endpoint (last 30 days)
```spl
index=web OR index=proxy OR index=nginx
  (uri="*/api/v1/execPlaylist*" OR cs_uri_stem="*/api/v1/execPlaylist*")
| stats count min(_time) as first_seen max(_time) as last_seen
    by src_ip, http_method, uri, user_agent, status
| sort - count
```

### 1b. Injected yt-dlp option strings in the URI or body
```spl
(index=web OR index=proxy) uri="*/api/v1/execPlaylist*"
  ("--exec" OR "--print" OR "--postprocessor-args" OR "--paths"
   OR "--output" OR "--config-locations" OR "--load-pages" OR "--import")
| table _time, src_ip, src_user, uri, http_user_agent, status, post_body
| sort - _time
```

### 1c. Unauthenticated access pattern (no auth cookie / no session)
```spl
index=web uri="*/api/v1/execPlaylist*"
  NOT (http_cookie="*session*" OR useragent="*Mozilla*")
| stats count by src_ip, uri, status
| sort - count
```

### 1d. Post-exploitation: the server user spawning shells or interpreters
```spl
index=endpoint sourcetype=XmlWinEventLog:Microsoft-Windows-Sysmon/Operational EventCode=1
  OR index=endpoint sourcetype=auditd
  (ParentProcess="*yt-dlp-web-ui*" OR parent_process="*yt-dlp-web-ui*")
  (Image="*\\sh.exe" OR Image="*\\bash" OR Image="*\\python*" OR Image="*\\perl*" OR Image="*\\powershell*")
| table _time, host, User, ParentProcess, Image, CommandLine
| sort - _time
```

### 1e. New files written by the server user around a hit
```spl
index=endpoint (sourcetype=XmlWinEventLog:Sysmon EventCode=11 OR sourcetype=auditd type=CREATE)
  User="*yt-dlp*" OR Process="*yt-dlp-web-ui*"
| stats count by host, User, TargetFilename
| sort - count
```

---

## 2. Microsoft Sentinel KQL

### 2a. Endpoint access
```kql
W3CIISLog
| where TimeGenerated > ago(30d)
| where csUriStem has "/api/v1/execPlaylist"
| summarize Requests = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated)
          by Computer, cIP, csMethod, csUriStem, csUserAgent, scStatus
| order by Requests desc
```

### 2b. Injected option strings
```kql
W3CIISLog
| where TimeGenerated > ago(30d)
| where csUriStem has "/api/v1/execPlaylist"
| where csUriQuery has_any ("--exec", "--print", "--postprocessor-args",
                            "--paths", "--output", "--config-locations",
                            "--load-pages", "--import")
| project TimeGenerated, Computer, cIP, csMethod, csUriStem, csUriQuery, csUserAgent, scStatus
| order by TimeGenerated desc
```

### 2c. Process creation from the service account
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName has "yt-dlp-web-ui"
      or ProcessCommandLine has "yt-dlp-web-ui"
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc
```

### 2d. File writes by the service account
```kql
DeviceFileEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName has "yt-dlp-web-ui"
| summarize Files = count() by DeviceName, FolderPath, FileName, ActionType
| order by Files desc
```

---

## 3. Plain grep / jq on raw logs

### 3a. nginx / Apache access log
```bash
# Any request to the endpoint
grep -E 'POST /api/v1/execPlaylist' /var/log/nginx/access.log | tail -100

# With injected option strings
grep -E '/api/v1/execPlaylist' /var/log/nginx/access.log \
  | grep -E -- '--exec|--print|--postprocessor-args|--paths|--output|--config-locations|--load-pages|--import'

# Count per source IP (quick triage)
grep -E '/api/v1/execPlaylist' /var/log/nginx/access.log \
  | awk '{print $1}' | sort | uniq -c | sort -rn | head -20
```

### 3b. JSON access logs with jq
```bash
# Requests to the endpoint
jq -r 'select(.url // .cs_uri_stem // .request_uri | test("/api/v1/execPlaylist"))
       | [.time // .timestamp, .remote_addr // .c_ip, .method // .cs_method,
          .url // .request_uri, .status // .sc_status] | @tsv' access.log

# Requests to the endpoint that also carry an injected option string
jq -r 'select((.url // .request_uri | test("/api/v1/execPlaylist"))
          and ((.url // .request_uri) | test("--exec|--print|--postprocessor-args|--paths|--config-locations")))' \
   access.log
```

### 3c. Host side: is the service even here, and what is listening
```bash
# Processes
ps -eo pid,user,comm,args | grep -i 'yt-dlp-web-ui' | grep -v grep

# Listeners (adjust the port to your deployment)
ss -ltnp | grep -E ':(8080|8081|3000|9000)\b'

# Files written recently by the service user (example user: ytdlp)
find /tmp /var/tmp /home -user ytdlp -newermt '-7 days' -type f 2>/dev/null | head -50
```

---

## 4. What a hit means

- **1a / 2a / 3a**: the endpoint was reached. If the caller is not a known
  authorised user, that is your incident. The endpoint is unauthenticated in the
  affected versions, so "someone used the web UI" and "someone probed the API" look
  identical in the logs — check the source.
- **1b / 2b / 3b**: option-injection strings in the request. Treat as a likely
  injection attempt (CWE-88) and pivot to the host: process creation (1d/2c),
  file writes (1e/2d), and outbound connections from the server.
- **1c**: no session/auth markers — consistent with the unauthenticated nature of
  the flaw, and with automated scanning.

If any of these fire, run `check_exposure.sh` on the host and follow `mitigate.sh`
(the first step is to stop exposing the API; the endpoint should not be reachable
by untrusted networks at all).
