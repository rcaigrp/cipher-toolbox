# Hunt queries — CODESYS online-service exposure

## Splunk SPL
index=network earliest=-24h | stats count by src, dst, dest_port | where dest_port IN (850,851,852) | sort -count

## Microsoft Sentinel / KQL
NetworkEvents
| where DestinationPort in (850,851,852)
| where RemoteIPType == "Public" or IPType(RemoteIP) == "Private"
| summarize Count=count() by RemoteIP, DestinationPort, bin(TimeGenerated, 1h)

## grep / jq on host logs
grep -iE 'codesys|plc' /var/log/syslog | tail -100
journalctl -u 'codesys*' --since '-24h'

## Local check
ss -tlnp | grep -E ':(850|851|852)\b'
