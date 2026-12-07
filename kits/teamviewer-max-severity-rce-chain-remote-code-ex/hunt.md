# Hunt queries — CVE-2026-125690

All queries assume you have log/host telemetry. Full details are withheld; these find
TeamViewer presence and suspicious activity, not a known exploit.

## grep / jq (local logs / package dbs)
- Linux: `dpkg -l | grep -i teamviewer; rpm -qa | grep -i teamviewer; systemctl list-units | grep -i teamviewer; ss -tlnp | grep 5938`
- jq on JSON telemetry (e.g. EDR): `jq 'select(.CommandLine | test("teamviewer";"i"))' events.json`

## Splunk SPL
```
index=sysmon (Image="*teamviewer*" OR CommandLine="*teamviewer*")
| stats count by host, Image, CommandLine
```
```
index=auth (service=teamviewerd OR ServiceName=*TeamViewer*)
| eval status=if(Message LIKE "*stopped*","stopped","started")
| stats count by host, status
```

## Microsoft KQL (Advanced Hunting / Sentinel)
```
DeviceProcessEvents
| where ProcessCommandLine has "teamviewer"
| summarize count() by DeviceName
```
```
DeviceEvents
| where ActionType == "ServiceStopped" and AdditionalFields has "TeamViewer"
| summarize count() by DeviceName, Timestamp
```

## Network (Suricata / Zeek)
- Alert on any established connection to a service on port 5938 that is not an approved TeamViewer peer.
- For TLS, flag unrecognized SNI or certificates combined with TeamViewer-like user agents (low-confidence, triage only).
