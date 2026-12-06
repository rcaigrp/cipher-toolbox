# Hunt queries — CVE-2026-144937

Firmware/config review (grep/jq on device exports or config files):
  rg -i '03\.03\.14\.11|ucloud|app_set_ucloud_info_manage_en' ./firmware-exports

Splunk SPL:
  index=network (ucloud OR "app_set_ucloud_info_manage_en" OR "03.03.14.11") | stats count by src_ip, host

Microsoft KQL (DeviceNetworkEvents):
  DeviceNetworkEvents
  | where RemotePort in (80,443,8080,8443)
  | where RemoteUrl has_any ("ucloud","03.03.14.11") or RemoteIP in (DeviceTendaAC5 list = use inventory)
  | summarize count() by RemoteIP

Review notes:
- Search for AC5 units running firmware 03.03.14.11; alert on any exposure beyond trusted LAN.
- Confirm whether ucloud/management interfaces are reachable from untrusted networks; if yes, isolate.
