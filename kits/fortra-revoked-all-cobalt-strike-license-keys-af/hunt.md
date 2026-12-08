# Hunt queries (read-only)

Splunk SPL:
index=sysmon (Image|endswith="teamserver" OR Image|endswith="beacon" OR Image|endswith="cobaltstrike")
index=proxy (dst_host="*cobaltstrike*" OR dst_host="*fortra.com")

Microsoft KQL (DeviceProcessEvents):
DeviceProcessEvents | where FileName in~ ("cobaltstrike","teamserver","beacon") | project Timestamp, DeviceName, FileName, InitiatingProcessFileName

grep/jq on local files:
grep -ri -E "cobaltstrike|teamserver|cs_license" --exclude-dir=.venv .
find / -name '*cobaltstrike*' -o -iname 'teamserver' 2>/dev/null | head
