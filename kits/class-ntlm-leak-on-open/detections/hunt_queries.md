# Hunt queries: NTLM-leak-on-parse class

These look for the **behaviour**, so they still work when the next CVE in the class is a file
type nobody has written a signature for yet. Replace index/source names with yours.

## 1. The primitive: an endpoint that reached a share it does not own

The single highest-value query. If this returns noise, the noise is your allow-list problem.

**Splunk**
```
index=windows EventCode=5156 DestinationPort IN ("445","139") Direction="Outbound"
  [ | inputlookup append=t known_file_servers | `not_search` ]
| stats count values(DestinationHostname) as dest min(_time) as first max(_time) as last
  by Computer SourceImage
| where count > 0
| sort - count
```

**Microsoft 365 Defender (KQL)**
```
DeviceNetworkEvents
| where RemotePort in (445, 139)
| where InitiatingProcessFolderPath !in~ (@"\Windows\System32\", @"\Program Files\")
| where !RemoteIP in~ (["known_file_servers"])
| summarize Connections = dcount(RemoteIP), First = min(Timestamp),
            Hosts = make_set(ComputerName, 50) by InitiatingProcessFileName, RemoteIP
| sort by Connections desc
```

**EQL (Elastic)**
```
process where host.os.type == "windows" and
  network.direction == "egress" and
  destination.port in (445, 139) and
  not process.executable like ("C:\\Program Files\\*", "C:\\Windows\\*")
```

## 2. The precursor pair: parser process from an untrusted path, then SMB within 60s

This is the pair that catches the class before the CVE exists.

**KQL**
```
let untrusted = (
  DeviceFileEvents | where FolderPath has_any (@"\Downloads\", @"\Temp\", @"\INetCache\", @"\Public\")
  | where FileName endswith (".lnk", ".url", ".scf", ".library-ms", ".emf", ".wmf", ".svg",
                             ".appref-ms", ".msc", ".docm", ".xlsm")
  | project ComputerName, FileName, FolderPath, Timestamp
);
DeviceEvents
| where ActionType in ("OpenFileMappedAsImage", "FileOpened", "ImageLoad")
| where FileName endswith (".lnk", ".url", ".scf", ".library-ms", ".emf", ".wmf", ".svg")
| join hint.strategy=biased (untrusted) on ComputerName, FileName
| where Timestamp between (untrusted.Timestamp .. 60s)
| join kind=leftouter (
    DeviceNetworkEvents | where RemotePort in (445, 139)
  ) on ComputerName
| project Timestamp, ComputerName, FileName, InitiatingProcessFileName, RemoteIP, RemotePort
| sort by Timestamp desc
```

**Splunk**
```
index=sysmon EventCode IN (1,11)
  (Image="*\\Downloads\\*" OR Image="*\\Temp\\*" OR Image="*\\INetCache\\*" OR Image="*\\Public\\*")
  AND (OriginalFileName="explorer.exe" OR OriginalFileName="OUTLOOK.EXE"
       OR OriginalFileName="WINWORD.EXE" OR OriginalFileName="mshta.exe" OR OriginalFileName="mstsc.exe")
| rename Image as proc
| join type=inner max=0 proc [ search index=windows EventCode=5156 DestinationPort IN ("445","139")
    | eval ts=relative_time(_time,"@60s") | table Computer,ts ]
| stats values(DestinationHostname) as smb_dest by Computer, proc, _time
```

## 3. The lure inventory: where do these files actually land?

Sweep before you sweep after. Run this on your mail gateway store, web roots and file shares.

**Kusto (Azure File Storage / M365 API surface)**
```
DeviceFileEvents
| where FileName endswith ".lnk" or FileName endswith ".library-ms" or FileName endswith ".scf"
| where InitiatingProcessFolderPath has @"\Windows\Explorer.exe"
| summarize by ComputerName, FileName, FolderPath
| where FolderPath has_any (@"\Downloads\", @"\Desktop\", @"\OneDrive\", @"\Public\")
```

**Linux/macOS control plane (share-side detection, no Windows agents needed)**
```
# On a Samba file server, log every authentication attempt with the requesting host and user.
# Any authentication from a workstation IP is a probable capture event.
smbcontrol all log level=3
# then: grep for NTLM_SESSION_SETUP against known-bad or unexpected client addresses
grep -E "session setup|NTLMSSP" /var/log/samba/log.* | awk '{print $1}' | sort | uniq -c | sort -rn
```

## 4. The payoff: accounts still authenticating with NTLM

```
# Windows Security log, NTLM audit (Event 4624 with Logon Process Ntlm / Authentication Package NTLM)
index=windows EventCode=4624 Logon_Process="Ntlm-Security" OR Authentication_Package="NTLM"
| stats count min(_time) as first max(_time) as last by Account_Name, Workstation_Name, Source_Network_Address
| sort - count
```
Any high-privilege account in that table is an NTLM-exposure finding on its own, patch or no patch.

## 5. Honeytoken use (zero false positives)

Create a fake share account and a fake hostname, publish the name only in places an attacker
enumerates (DNS, fake `smb.conf`, decoy `\\CORPFILE-BAK\` in a wiki page), then:

```
index=windows EventCode=4624 Account_Name="svc_filebak$" OR ComputerName="CORPFILE-BAK"
| table _time, Computer, Account_Name, IpAddress, Logon_Process
| `alert_now`
```

Legitimate use of that account is impossible by construction. Any hit is an incident.

## 6. Dev-tooling variant (the CVE-2026-123532 shape)

Developers check out untrusted repos. Look for symlink creation with a remote target.

```
# On the developer workstation, Sysmon EID 11 (FileCreate) or EID 7 (ImageLoad) is noisy;
# instead audit the repos themselves:
find ~/repos -type l -exec readlink {} \; 2>/dev/null | grep -E '^\\\\|^file://' | sort -u
# And on the server side, scan incoming repo archives with detections/ntlm_leak.yar:
yara -r detections/ntlm_leak.yar /path/to/incoming/repos
```