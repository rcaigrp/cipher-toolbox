# Hunt queries — CVE-2026-160415 (Volumio callMethod OS command injection)

Everything here is host/network-side hunting for the *behaviour* the bug enables.
The NVD record supplies **no indicators of compromise** — no hashes, no IPs, no
malware families. These queries target the attack *pattern*: a node/volumio
process spawning a shell that runs a network tool, writes persistence, or touches
sensitive files. Treat hits as "investigate", not "confirmed compromise".

---

## 1. Process-creation hunting (EDR / auditd / Sysmon-for-Linux)

The core signal: a `node`/`nodejs` process whose command line references `volumio`
spawning a shell (`sh`, `dash`, `bash`) whose command line contains a network tool
or a sensitive path.

### Splunk SPL — process creation (auditd / osquery / EDR)

```spl
index=endpoint sourcetype=auditd OR sourcetype=WinEventLog:Security OR sourcetype=endpoint:process_creation
( (process_name="node" OR process_name="nodejs" OR process="*node*" OR parent_process="*node*")
  AND (process_command_line="*volumio*" OR parent_command_line="*volumio*")
  AND ( (process_name="sh" OR process_name="dash" OR process_name="bash" OR process="*/bin/sh")
        AND (process_command_line="*wget*" OR process_command_line="*curl*"
             OR process_command_line="*nc *" OR process_command_line="*ncat*"
             OR process_command_line="*socat*" OR process_command_line="*base64 -d*"
             OR process_command_line="*chmod +s*" OR process_command_line="*bash -i*"
             OR process_command_line="*/dev/tcp/*" OR process_command_line="*authorized_keys*"
             OR process_command_line="*crontab*" OR process_command_line="*/etc/passwd*"
             OR process_command_line="*/etc/shadow*" OR process_command_line="*ld.so.preload*") )
)
| table _time host parent_process process_command_line user
| sort -_time
```

### Microsoft KQL — Defender for Endpoint / Linux advanced hunting

```kql
DeviceProcessEvents
| where FileName in~ ("node", "nodejs")
   or (ProcessCommandLine contains "volumio")
| where InitiatingProcessCommandLine contains "volumio"
   or ProcessCommandLine contains "volumio"
| where FileName in~ ("sh", "dash", "bash")
   or ProcessCommandLine has_any ("wget", "curl", "ncat", "socat", "base64", "chmod", "/dev/tcp", "authorized_keys", "crontab", "ld.so.preload")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, AccountName
| order by Timestamp desc
```

### Plain grep / jq — auditd on the device itself (read-only)

```bash
# auditd: node -> sh chains referencing volumio, then a network/persistence tool
ausearch -x sh -i 2>/dev/null | grep -iE 'volumio' -A2 -B2
# or, if you ship raw audit logs as JSON (auditbeat/jq):
jq -r 'select(.exe | test("node|nodejs")) | select(.cmdline | test("volumio")) | .ppid + " " + .pid + " " + .cmdline' \
   /var/log/audit/audit.log 2>/dev/null | head -50
# Any shell child of volumio running a downloader / reverse-shell primitive:
grep -aE '(wget|curl|nc |ncat|socat|base64 -d|/dev/tcp|authorized_keys|crontab|ld\.so\.preload)' \
   /var/log/audit/audit.log 2>/dev/null | grep -ai volumio | head -50
```

---

## 2. Network hunting — who can reach TCP/3000

Port 3000 is the exposure surface. The whole vuln collapses if 3000 is unreachable
from untrusted networks — but it is also a common port, so **confirm the
destination is actually Volumio** before scoping.

### Netflow / firewall — connections to TCP/3000 from non-management segments

```spl
index=network sourcetype=flow
( DestinationPort=3000 OR destination_port=3000 )
| stats count, values(SourceIp), values(DestinationIp), min(_time), max(_time) by SourceIp, DestinationIp
| where NOT (cidrmatch("192.168.0.0/16", SourceIp))   // adjust to YOUR trusted mgmt CIDR
| sort -count
```

### KQL — Defender / firewall (Azure Firewall, PAN, etc.)

```kql
CommonSecurityLog
| where DestinationPort == 3000
| summarize Requests = count(), SrcIPs = make_set(SourceIP), DstIPs = make_set(DestinationIP) by DeviceVendor, DestinationPort
| order by Requests desc
```

### On-host: what is listening, and on which interface

```bash
ss -tlnp | grep -E ':3000\b'
# Look for 0.0.0.0:3000 or :: :3000 (all interfaces = exposed) vs 127.0.0.1:3000 (local only).
# A Volumio bind on 0.0.0.0:3000 reachable from untrusted networks is the risk.
```

---

## 3. Filesystem / persistence hunt (post-injection triage)

If a device was reachable from untrusted networks **before** patching, assume
root compromise until proven otherwise. Look for what the injected command may
have left behind — do this **before** rebooting, preserving process/socket state.

```bash
# New/modified accounts and keys
grep -vE '^#|^$' /etc/passwd /etc/shadow 2>/dev/null | tail -20
find /root /home -name authorized_keys -newermt "-14 days" -ls 2>/dev/null
# Cron / systemd persistence added recently
ls -la /etc/cron* /var/spool/cron 2>/dev/null
find /etc/systemd /lib/systemd -newermt "-14 days" -ls 2>/dev/null | grep -iE '\.service|\.timer'
grep -rlE 'wget|curl|nc |ncat|socat|base64' /etc/cron* /etc/systemd 2>/dev/null
# rc.local / preload
cat /etc/rc.local 2>/dev/null; ls -la /etc/ld.so.preload 2>/dev/null
# SUID bits set recently (privilege escalation leftovers)
find / -xdev -perm -4000 -newermt "-14 days" -ls 2>/dev/null
# Suspicious outbound sockets / processes right now
ss -tunap 2>/dev/null | grep -viE '127\.0\.0\.1|::1'
ps -ef | grep -iE 'volumio|node' | grep -v grep
```

### KQL — recent account / file creation on a Linux device

```kql
DeviceFileEvents
| where FolderPath has_any ("/etc/cron", "/etc/systemd", "/root/.ssh", "/home/")
   and FileName endswith_any (".service", ".timer", "authorized_keys", "rc.local")
   and Timestamp > ago(14d)
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessFileName, ActionType
| order by Timestamp desc
```

---

## 4. Exposure / inventory scoping (which devices are < 4.264)

Volumio does not publish a single remote version API here; inventory from your
management plane / asset DB, then confirm per device:

- SSH in and check the OS release: `cat /etc/os-release; volumio --version 2>/dev/null` (read-only).
- Anything **< 4.264** is affected. The 4.264 release (11 Dec 2026) changelog is
  Raspberry-Pi-only in public notes — per-device patched version strings for
  PC/Primo/Rivo/Motivo are **unconfirmed**, so verify the actual running build,
  not just the product family.

### Inventory query against an asset table (adjust to your CMDB)

```sql
SELECT hostname, ip, model, volumio_version
FROM assets
WHERE product LIKE '%volumio%'
ORDER BY volumio_version;
-- flag rows where volumio_version < '4.264'
```

---

## 5. What "clean" looks like

- No node/volumio process spawning shells with wget/curl/nc/socat/base64//dev/tcp.
- No recent authorized_keys / cron / systemd additions on any Volumio host.
- TCP/3000 reachable only from the trusted management segment; no flow from
  untrusted sources to :3000.
- All inventoried devices report a build ≥ 4.264 (or are isolated).

If all of the above hold and inventory is complete, treat the exposure as closed.
Any single hit = open an investigation ticket, capture process/socket state,
then patch + isolate.
