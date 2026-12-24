# Hunt queries — SonicWall SMA 1000 mgmt API auth bypass (CVE-2026-152654)

Search 30–90 days of logs for **suspicious access to the SMA management plane**. The vulnerability
is an authentication bypass on the management console REST API (config read + security-setting
change; possible OS takeover where SSH is reachable). No vendor IoCs were published in the material
available, so these hunts are behaviour-based: who touched the mgmt interface, from where, and did
anything look like config read/export or setting change.

Substitute your real values:
- `SMA_MGMT_HOST` / `SMA_MGMT_IP`: the appliance management hostname/IP.
- `TRUSTED_ADMIN_NETS`: your allowlisted admin networks.
- Field names: adapt to your parser (these assume common Splunk/KQL shapes).

## Splunk SPL

### 1. Any access to the SMA management interface from outside trusted admin nets
```spl
index=firewall OR index=proxy (dest_host="SMA_MGMT_HOST" OR dest_ip="SMA_MGMT_IP")
  (uri_path="*/cgi-bin/dispatch*" OR uri_path="/api/*" OR uri_path="*/-/sat/*")
| where NOT (src_ip IN ("10.0.0.0/8"))   /* TODO: your trusted mgmt ranges */
| stats count min(_time) as first max(_time) as last by src_ip user_agent uri_path
| sort -count
```

### 2. Config read/export pattern on the mgmt API
```spl
index=firewall OR index=appliance_log dest_host="SMA_MGMT_HOST"
  (uri_path="*config*" OR uri_path="*export*" OR uri_path="*backup*")
| where NOT (src_ip IN ("10.0.0.0/8"))
| table _time src_ip user_agent uri_path http_method status
```

### 3. Burst probing (enumeration before/after a bypass attempt)
```spl
index=firewall dest_host="SMA_MGMT_HOST" uri_path IN ("/api/*","/cgi-bin/*")
| bin _time span=5m
| stats dc(uri_path) as distinct_paths count as total by src_ip _time
| where distinct_paths > 20 OR total > 100
```

### 4. SSH to the mgmt interface from non-admin source (post-bypass OS takeover risk)
```spl
index=firewall dest_host="SMA_MGMT_HOST" dest_port=22
| where NOT (src_ip IN ("10.0.0.0/8"))
| table _time src_ip src_port action bytes_in bytes_out
```

### 5. Off-hours admin sessions to the mgmt interface
```spl
index=firewall dest_host="SMA_MGMT_HOST"
| eval hour=strftime(_time,"%H")
| where hour < "06" OR hour > "22"
| stats count by src_ip user_agent hour_date
```

## Microsoft KQL (Sentinel / Defender Advanced Hunting shapes)

### 1. Mgmt interface access from untrusted source
```kql
CommonSecurityLog
| where DestinationHostName == "SMA_MGMT_HOST" or DestinationIP == "SMA_MGMT_IP"
| where RequestUri has_any ("/cgi-bin/dispatch", "/api/", "/-/sat/")
| where not (SourceIP in~ ("10.0.0.0"))   // TODO: your trusted ranges
| summarize Requests=count(), First=min(TimeGenerated), Last=max(TimeGenerated)
    by SourceIP, RequestUri, UserAgent
| order by Requests desc
```

### 2. Config-read style requests
```kql
CommonSecurityLog
| where DestinationHostName == "SMA_MGMT_HOST"
| where RequestUri has_any ("config", "export", "backup")
| where not (SourceIP in~ ("10.0.0.0"))
| project TimeGenerated, SourceIP, RequestUri, RequestMethod, ResponseStatus
```

### 3. DeviceNetworkEvents style (if appliance telemetry exists)
```kql
DeviceNetworkEvents
| where RemoteUrl has "SMA_MGMT_HOST" or RemoteIP == "SMA_MGMT_IP"
| where not (InitiatingProcessFilePath has @"\\Program Files\\")  // rough admin-tool filter
| summarize by DeviceName, InitiatingProcessFileName, RemoteIP, RemoteUrl
```

## Plain grep / jq (raw log files)

### 1. Apache/nginx-style access log for the mgmt vhost
```sh
# Requests to mgmt API paths not from trusted nets (adjust CIDRs manually)
zgrep -hE ' (GET|POST|HEAD) (/api/|/cgi-bin/dispatch|/-/sat/)' /var/log/sma-mgmt/*.log* 2>/dev/null \
  | grep -vE '^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)' \
  | awk '{print $1, $6, $7, $9}' | sort | uniq -c | sort -rn | head -50
```

### 2. JSON logs with jq
```sh
# Config-ish URIs from unexpected sources
jq -r 'select(.uri | test("config|export|backup"))
        | select(.src_ip | test("^(10\\.|192\\.168\\.)") | not)
        | [.time, .src_ip, .method, .uri, .status] | @tsv' \
  /var/log/sma/*.json 2>/dev/null | sort | head -100
```

### 3. Failed/successful auth pairs around the advisory publication window (2026-12-17 onward)
```sh
grep -hE '2026-12-(1[7-9]|2[0-9])' /var/log/sma/auth*.log* 2>/dev/null \
  | grep -E '(login|auth|session)' | awk '{print $1}' | sort | uniq -c | sort -rn | head
```

## What a real hit looks like (triage)

- **Suspicious**: mgmt API/console hits from IPs with no admin relationship, unknown user-agents,
  bursts of distinct API paths, config/export GETs from odd sources, SSH to mgmt from outside.
- **Likely benign**: your own scanners/automation (coordinate allowlists), admin travel ranges you
  forgot to document.
- **If confirmed hostile access**: treat as potential compromise of the class impact — read config
  exposure, changed security settings, possible OS access via SSH. Preserve logs, rotate all admin
  credentials for the appliance, review every security-relevant setting, and check for unexpected
  local/OS accounts if SSH was reachable.

## Unknowns to re-check (not established in the material available)

- Vendor-published IoCs (none seen in the advisory excerpt reviewed).
- Whether a public PoC exists — none confirmed at time of writing.
- CISA KEV status — not listed at time of writing.
- Exact fixed firmware build (advisory excerpt cut off before the workaround/fix details).