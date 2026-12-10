# Hunt queries — iNetVu 7715 ACU exposure (CVE-2026-148947/148948/149026/148949)

Behaviour-class hunts. The advisory names no endpoints, so search for **action
classes**: passwords in URLs, antenna/RF control verbs from non-management
hosts, and ACU management traffic at all. Tune field names and IP ranges to
your stack.

## 1. Splunk SPL — passwords in URL query strings (CVE-2026-149026 class)

```spl
(index=proxy OR index=pan_log OR sourcetype=bluecoat:proxysg)
(src_ip=<YOUR_MGMT_SEGMENT>) dest_port IN (80,8080)
(uri_query="*password=*" OR uri_query="*pass=*" OR uri_query="*pwd=*" OR uri_query="*userpass=*")
| stats count min(_time) as first max(_time) as last by src_ip dest_ip uri_path
| sort -count
```
Expected volume on a patched estate: zero. Any hit = credential material in
proxies, logs, and Referer leaks; rotate those passwords after patching.

## 2. Splunk SPL — antenna/RF control verbs from outside the mgmt segment (CVE-2026-148948 class)

```spl
(index=firewall OR index=netflow) dest_port=80
(dest_ip IN (<ACU_SUBNET_1>,<ACU_SUBNET_2>))
NOT (src_ip IN (<MGMT_HOSTS>))
| eval hit=case(
    like(uri,"%stow%") OR like(uri,"%deploy%") OR like(uri,"%peak%") OR
    like(uri,"%sweep%") OR like(uri,"%transmit%") OR like(uri,"%tx_enable%"), "antenna-control",
    1=1, "other")
| where hit="antenna-control"
| stats count values(uri) by src_ip dest_ip _time
```

## 3. Splunk SPL — global-session misuse heuristic (CVE-2026-148947 class)

The ACU issues ONE session for the whole device. Hunt for the ACU's cookie
being used from two source IPs within a short window (a normal client would
not do this; the flaw makes it trivial for an attacker):

```spl
index=proxy dest_ip IN (<ACU_IPS>)
| eval sess=coalesce(cookie,"none")
| stats values(src_ip) as srcs dc(src_ip) as n_src min(_time) as first max(_time) as last by sess
| where n_src > 1
| table srcs n_src first last sess
```
Caveat: on an unpatched ACU this can also fire for legitimate multi-admin use —
that ambiguity is the vulnerability. Every hit gets investigated.

## 4. Microsoft 365 / Defender KQL — admin workstations touching ACU subnets

```kql
DeviceNetworkEvents
| where RemotePort in (80, 8080)
| where RemoteIP has_prefix "10.66." or RemoteIP startswith "192.168.100."
| summarize Connections = dcount(RemoteIP), First = min(TimeGenerated), Last = max(TimeGenerated) by DeviceName, InitiatingProcessFileName, RemoteIP
```
Replace prefixes with your real ACU subnets. Investigate any process that is
not the sanctioned management tool.

## 5. Plain grep/jq on a local proxy/Zeek/http log capture

Given a JSON-lines HTTP log of ACU-facing traffic:

```bash
# passwords in query strings
jq -r 'select(.uri != null) | select(.uri | test("[?&](password|pass|pwd|userpass)=")) |
       [.ts, .src, .uri] | @tsv' httpd.log.tsv > passwords_in_url.tsv

# antenna-control verbs
jq -r 'select(.uri != null) | select(.uri | test("(stow|deploy|peak|sweep|transmit|tx_enable)"; "i")) |
       [.ts, .src, .method, .uri] | @tsv' httpd.log.tsv > antenna_control.tsv
```

Zeek `http.log` alternative:
```bash
zeek-cut ts id.orig_h id.resp_h uri method < http.log |
  awk 'tolower($0) ~ /stow|deploy|peak|sweep|transmit|tx_enable|password=/'
```

## 6. Asset inventory hunt (before you can hunt anything else)

You cannot detect what you have not inventoried. From your CMDB / DHCP /
DNS, list every host whose name or MAC OUI suggests C-COM iNetVu hardware,
then version-check each one by hand (device web UI, About page) against
**9.11.1.1**. Firmware is obtained via C-COM support — there is no public
download to hash-compare against.
