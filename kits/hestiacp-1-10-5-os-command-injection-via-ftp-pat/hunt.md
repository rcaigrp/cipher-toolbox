# Hunt Queries - HestiaCP CVE-2026-160185 (v-change-web-domain-ftp-path command injection)

Log formats for HestiaCP's own audit logs are not publicly documented field-by-field; field names below (CommandLine, Image, ParentImage, etc.) must be tuned to whatever command-line audit source (Sysmon for Linux, auditd, EDR, osquery, or your syslog/HESTIA log shipper) feeds your SIEM. No public IOCs, hashes or network indicators for this CVE were found in NVD or the vendor advisory (GHSA-jhgf-cvhh-vr4x) - hunt on behaviour, not indicators.

## Splunk SPL

### 1. HestiaCP ftp_path command calls containing shell metacharacters
```
index=linux sourcetype=*:linux:audit* OR sourcetype=sysmon:ProcessTerminate OR sourcetype="XmlWinEventLog":Sysmon
(CommandLine="*v-change-web-domain-ftp-path*")
AND (CommandLine="*;*" OR CommandLine="*$(*" OR CommandLine="*`*" OR CommandLine="*|*" OR CommandLine="*&&*" OR CommandLine="*||*")
| table _time host user CommandLine ParentCommandLine
| sort -_time
```

### 2. sed (or a shell) spawned as a child of a HESTIA bin/v-* script, with suspicious arguments
```
index=* sourcetype=sysmon:ProcessTerminate OR sourcetype="windows:sysmon"
(ParentCommandLine="*/usr/local/hestia/bin/v-*" OR ParentCommandLine="*v-change-web-domain-ftp-path*")
AND (Image="*\\sed*" OR Image="*/bin/sh" OR Image="*/bin/bash" OR Image="*\\curl*" OR Image="*\\wget*" OR Image="*\\perl*")
AND (CommandLine="*$(*" OR CommandLine="*`*" OR CommandLine="*;*" OR CommandLine="*&&*")
| table _time host parent_process Image CommandLine ParentCommandLine
| sort -_time
```

### 3. Correlate against a known-bad user: any non-admin HestiaCP user running the FTP path change
```
index=* sourcetype=*
(CommandLine="*v-change-web-domain-ftp-path*")
| eval user=if(isnotnull(User), User, "unknown")
| stats count min(_time) as first_seen max(_time) as last_seen by host user
| where user!="admin" AND user!="unknown"
```

## Microsoft 365 / Defender KQL (Linux machines on Defender for Endpoint)
```
DeviceProcessEvents
| where FileName has_any ("sed", "sh", "bash", "curl", "wget", "perl", "python", "python3")
| where ProcessCommandLine has_any ("v-change-web-domain-ftp-path", "/usr/local/hestia/bin/v-")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, AccountName
| order by Timestamp desc
```

```
DeviceProcessEvents
| where ProcessCommandLine has "v-change-web-domain-ftp-path"
| extend hasMeta = tostring(ProcessCommandLine) matches @"[;`$()|&]"
| where hasMeta == true
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

## Plain grep / jq (single host, no SIEM)

### HestiaCP's own log directory (if present)
```bash
grep -RiE 'v-change-web-domain-ftp-path' /var/log/hestic/ /usr/local/hestia/log/ 2>/dev/null
```

### auditd EXECVE records, if auditd is enabled
```bash
ausearch -x /usr/local/hestia/bin/v-change-web-domain-ftp-path -i 2>/dev/null | grep -E '[;|&`]'
```
or, from raw audit logs:
```bash
grep -h 'v-change-web-domain-ftp-path' /var/log/audit/audit.log* 2>/dev/null \
  | jq -r 'select(.type=="EXECVE") | .argv[]?' 2>/dev/null | grep -E '[;`|&]'
```
(`jq` is only available if your audit logs are already in JSON form; otherwise use the `ausearch` line above.)

### Shell history of the hestiacp user / root, for manual follow-up
```bash
for h in /root/.*history /home/*/.bash_history; do
  [ -f "$h" ] && grep -Hn 'v-change-web-domain-ftp-path' "$h" 2>/dev/null
done
```

## What a hit means
- On a host running HestiaCP <= 1.10.5: treat as a **possible root compromise**, not just a policy violation. Tenant users (non-admin, with a web domain + FTP account) are exactly the population that can trigger this. Rotate credentials/secrets reachable from that host and review for other root-level HESTIA script abuse, not only this one script.
- On a host already patched to >= 1.10.6: the specific injection vector is fixed; still review the hit for other unrelated issues (e.g. a different, unfixed sibling script) since this class of bug (unquoted user input into shell in `bin/v-*` root scripts) recurs across HestiaCP releases.
