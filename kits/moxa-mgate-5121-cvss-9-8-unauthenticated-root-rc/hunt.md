# Hunt queries

## grep / jq (Linux logs)
```bash
grep -iE 'log/clear|log.*clear|diff ' /var/log/messages /var/log/syslog 2>/dev/null
jq -r 'select(.uri|test("log";"i") and test("clear";"i"))' access.log
```

## Splunk SPL
```spl
index=web (uri="*log*clear*" OR uri="*diff*") | stats count by src_ip, uri
index=sysmon (Image="*diff*" OR CommandLine="*diff*") | stats count by host, Image
```

## Microsoft KQL (EDR/M365)
```kql
DeviceProcessEvents | where FileName =~ "diff" or ProcessCommandLine has_any ("log/clear", "diff")
```

## Network hunt (Suricata/Snort)
Search for unauthenticated requests to the MGate management/local interface carrying "log" + "clear" in the URI.
