# CVE-2026-151066 — D-Link DIR-820L pre-auth path traversal — hunt queries

Sources: NVD record (published 2026-12-13), Nebusec/V0idTr4ce advisory (2026-12-13),
D-Link SAP10264 (L-series EOL/EOS). No IOCs were published with the CVE. The patterns
below are derived from the technical description (unauthenticated POSTs to the jjhttpd
CCP endpoints with `../` in multipart `filename=` values) — treat as inference, not vendor IOCs.

## What you need

- Anything that logs the DIR-820L admin UI (there is no modern JSON log on this firmware).
  Practical options: Suricata alerts from `detection/dir820l_ccp_path_traversal.rules`
  fed into your SIEM, a proxy, or manual log retrieval from the device.
- If you have Suricata alerts in your SIEM, search for the rule messages below.

## Suricata alert search (Splunk SPL)

```spl
index=ids sourcetype=suricata
  ("D-Link DIR-820L Unauthenticated CCP upload attempt" OR
   "D-Link DIR-820L CCP multipart traversal pattern" OR
   "D-Link DIR-820L admin UI access from WAN")
| stats count by src_ip, dest_ip, signature, _time
| sort -count
```

Triage: any `dest_ip` matching the DIR-820L admin address with the traversal signature
= device likely targeted; any WAN-sourced `dir820l_wan_admin_access` = policy violation
(admin UI must not be reachable from WAN at all).

## Microsoft Sentinel / KQL (if Suricata alerts are ingested as CommonSecurityLog)

```kql
CommonSecurityLog
| where DeviceVendor =~ "Suricata" or DeviceProduct =~ "*suricata*"
| where Message has_any ("DIR-820L", "jjhttpd")
| summarize Count = count() by SourceIP, DestinationIP, Message
| sort by Count desc
```

## Device-side grep (if you can pull logs from the router)

```bash
# Look for POSTs to the CCP handlers; the traversal payload lives in the multipart body,
# so also grep for ../ and ..%2f in filename= lines.
grep -aE 'POST /(cfg_op|fwupgrade|lang_upgrade)\.ccp' router_access.log* 2>/dev/null
zgrep -aE 'POST /(cfg_op|fwupgrade|lang_upgrade)\.ccp' router_access.log*.gz 2>/dev/null
grep -aE 'filename=.*(^\.\./|\.\.%2[fF]|\.\.%252[fF])' router_access.log* 2>/dev/null
```

jq variant if your logs are JSON lines (e.g. from a proxy):

```bash
jq -r 'select(.method=="POST" and (.path | test("/(cfg_op|fwupgrade|lang_upgrade)\\.ccp")))
       | [.time, .src, .path] | @tsv' proxy_access.jsonl 2>/dev/null
```

## Filesystem evidence check (post-incident, on the device)

A successful traversal write typically lands as a root-owned file outside the temp dir,
e.g. `/var/tmp/passwd`. Read-only; any hit means treat the device as compromised.

```bash
ls -la /var/tmp/passwd 2>/dev/null
find /var/tmp /tmp -maxdepth 1 -type f -newer /etc/passwd -ls 2>/dev/null | head -20
# Compare against firmware-shipped file list if you have one; anything root-owned in
# /var/tmp that the firmware does not ship is suspicious.
```

## Network asset hunt (find the devices first)

You cannot detect the exploit if you don't know where the devices are. Identify DIR-820L
(and the other EOL L-series: DIR-810L/820L/830L/826L/836L per SAP10264) on your network:

```bash
# From a management host you own: check ARP/DHCP tables for D-Link MAC prefixes.
# D-Link OUIs seen on DIR-820L units include c0:a0:bb and 14:d6:4d (verify against your
# own DHCP leases — prefix lists change; do not rely on this alone).
nmap --script broadcast-dhcp-discover 2>/dev/null | grep -iE 'dlink|dir-8' || true
```

Plus: check for HTTP banners identifying jjhttpd on your own management VLAN (read-only
GET to devices you own is fine; this is not scanning third parties).

## What "clean" looks like

- No Suricata alerts for the three CVE-2026-151066 signatures in the retention window.
- No WAN-sourced connections to the admin UI (the `dir820l_wan_admin_access` rule).
- No `/var/tmp/passwd` or unexpected root-owned files on any surviving device.
- Inventory shows the device replaced or isolated, WAN admin blocked.