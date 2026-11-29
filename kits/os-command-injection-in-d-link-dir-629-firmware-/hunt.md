# Hunt queries - CVE-2026-138201 (D-Link DIR-629 NTP service)

## Grep (web access log)
grep -iE '/DEVICE\.TIME\.php.*(server=[^&]*(\||;|\$\(|`|/bin/|wget|curl|nc |sh -c))' access.log

## Splunk SPL
index=web_logs (uri="*DEVICE.TIME.php*") (uri="*server=*") (uri="*|*" OR uri="*;*" OR uri="*$(*" OR uri="*`*" OR uri="*/bin/*" OR uri="*wget*" OR uri="*curl*") | stats count by src_ip, uri

## Microsoft KQL (Azure Monitor / Sentinel)
CloudAppEvents
| where ActionType contains "DEVICE.TIME.php"
| where AdditionalFields has_any("server=")
| where AdditionalFields has_any("|", ";", "$(", "`", "/bin/", "wget", "curl")
| summarize count() by SourceIP, RawEventData

## YARA/filesystem scan (own machine)
yara rules/cve-2026-138201.yar /path/to/scan

## Quick host checks
grep -ri "DEVICE.TIME.php" /etc /var/www 2>/dev/null
ss -tln | grep -E ':(80|443|53)\b'
