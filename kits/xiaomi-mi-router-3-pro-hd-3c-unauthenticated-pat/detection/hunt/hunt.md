# Hunt queries — CVE-2026-135497 (Xiaomi Mi Router extdisks path traversal)

Run these against whatever you have logs for. Replace the time window and
host/source filters to fit your SIEM. All are read-only.

## 1. Splunk SPL — web/proxy logs hitting the vulnerable endpoint

```spl
index=proxy OR index=web OR sourcetype=stream:http OR sourcetype=pan:traffic
(uri="*/api-third-party/download/extdisks*" OR url="*/api-third-party/download/extdisks*")
| stats count min(_time) as first max(_time) as last
    by src_ip dest_ip dest_host uri useragent
| sort - count
```

Traverse-specific (the actual exploit shape from the NVD record):

```spl
index=proxy OR index=web OR sourcetype=stream:http
(uri="*/api-third-party/download/extdisks*" AND (uri="*../*" OR uri="*%2e%2e*" OR uri="*%252e%252e*" OR uri="*%c0%ae*"))
| table _time src_ip dest_ip dest_host uri http_method status
| sort - _time
```

Follow-up: reads of `/etc/config/account` (the admin hash file named in the
NVD record) right after an extdisks hit:

```spl
(index=proxy OR index=web)
(uri="*/api-third-party/download/extdisks*")
| rename src_ip as client
| join typeinner client [ search index=* (uri="*etc/config/account*" OR uri="*etc/shadow*")
    | rename src_ip as client | table client _time uri ]
| table _time client dest_host uri
```

## 2. Microsoft Sentinel / Defender — KQL

```kql
// Azure Firewall / Application Gateway / any WAF record with a URI column
CommonSecurityLog
| where RequestUri has "/api-third-party/download/extdisks"
| summarize Hits=count(), First=min(TimeGenerated), Last=max(TimeGenerated)
    by SourceIP, DestinationIP, RequestUri, UserAgent
```

```kql
// Traverse-specific
CommonSecurityLog
| where RequestUri has "/api-third-party/download/extdisks"
    and (RequestUri has ".." or RequestUri has "%2e%2e" or RequestUri has "%c0%ae")
| project TimeGenerated, SourceIP, DestinationIP, RequestUri, Activity
| sort by TimeGenerated desc
```

## 3. nginx access logs on any reverse proxy / gateway in front of the device

```bash
# raw unencoded traversal
grep -E 'GET /api-third-party/download/extdisks\.\./' access.log*

# every encoded dot-dot variant (covers %2e %252e %c0%ae and mixed case)
grep -Ei 'GET /api-third-party/download/extdisks(%2e|%252e|%c0%ae|%uff0e){2}' access.log*

# any hit at all on the endpoint (broad — hostile on Mi routers)
grep -E 'GET /api-third-party/download/extdisks' access.log*
```

## 4. jq over JSON access logs (e.g. nginx JSON log_format, Envoy, Caddy)

```bash
# hits on the endpoint
jq -r 'select(.uri // .request_uri // "" | test("/api-third-party/download/extdisks"))
       | [.time_local // .timestamp, .remote_addr // .client_ip, .uri // .request_uri, .status] | @tsv' access.log*.json

# traverse-only
jq -r 'select((.uri // .request_uri // "") | test("/api-third-party/download/extdisks(\\.\\.|%2e%2e|%c0%ae|%252e%252e)"))
       | [.time_local // .timestamp, .remote_addr // .client_ip, .uri // .request_uri] | @tsv' access.log*.json
```

## 5. Firmware / config hunt (on a device you own and may inspect — not this machine)

Grep extracted firmware or a mounted rootfs for the vulnerable nginx block
and for the same alias-mismatch bug class elsewhere:

```bash
# the specific vulnerable endpoint
grep -Rns -- '/api-third-party/download/extdisks' /path/to/rootfs/

# bug class: "alias" with a trailing slash under a location WITHOUT one
grep -RnsE 'location\s+/[^;{]*[^/;[:space:]]\s*\{' /path/to/rootfs/etc/ | \
  while read -r loc; do :; done   # eyeball each hit; then:
grep -RnA2 'location .*[^/;[:space:]]\s*{' /path/to/rootfs/etc/nginx* 2>/dev/null | grep -B1 'alias .*/$'
```

Any nginx `alias` whose value ends in `/` under a `location` prefix that does
NOT end in `/` is the same off-by-one-slash class as CVE-2026-135497 — grep
every embedded web UI you maintain for it.

## 6. Asset inventory — find the devices before they find you

```bash
# from a host that may see the router's LAN (read-only, no scanning of
# third parties — only your own network segment you are authorised on)
nmap -p 80,443 --open 192.168.31.0/24 -oG - 2>/dev/null | \
  grep -Ei 'open' | while read -r line; do :; done
# then fingerprint: Mi Router web UI title / header
# curl -sI http://<host>/ | grep -i 'server:\|x-upnp\|miwifi'
```

(Use only on networks you own/are authorised to test. This kit never scans.)
