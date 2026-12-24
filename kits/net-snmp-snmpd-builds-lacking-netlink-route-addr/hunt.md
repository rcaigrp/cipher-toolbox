# Hunt queries — CVE-2026-151973 (Net-SNMP snmpd VACM drop → unauth SET to EXTEND-MIB)

Threat in one line: on Linux snmpd builds lacking `netlink/route/addr.h` the mibII
VACM module is silently dropped at compile time; any SNMPv1/v2c GET/SET with any
community string is accepted, and a SET to `NET-SNMP-EXTEND-MIB`
`nsExtendConfigTable` executes commands as the `snmpd` user. Fixed in 5.10.rc2.
Sources: NVD CVE-2026-151973 (CVSS 9.3, CWE-862, not in CISA KEV as of 2026-12-14),
GHSA-6wr7-vrc6-9j96.

OIDs worth hunting on (from NET-SNMP-EXTEND-MIB, standard net-snmp MIB):

| Object | OID |
|---|---|
| nsExtendConfigTable | 1.3.6.1.4.1.2021.100.5.3 |
| nsExtendCommand (row write target) | 1.3.6.1.4.1.2021.100.5.3.2 |
| nsExtendOutput1Line (read result of extend) | 1.3.6.1.4.1.2021.100.5.3.4 |
| VACM access table (should reject writes on healthy agent) | 1.3.6.1.6.3.15.1.2 |

## 1. Which hosts even run snmpd, and which version (Splunk SPL)

Inventory first — you cannot prioritize without the version/build picture:

```spl
index=endpoint (ProcessName="snmpd" OR ImageENDSWITH="\\snmpd" OR ImageENDSWITH="/snmpd")
| stats min(_time) as first_seen max(_time) as last_seen values(ProcessVersion) as version
  by host
| where like(version, "%5.10.pre%") OR like(version, "%5.10.rc%")
| `table host version first_seen last_seen`
```

If your EDR does not carry binary versions, run `check_exposure.sh` fleet-wide
(e.g. via Ansible/SCCM) and ingest the `--json` output into an index:

```spl
index=exposure_check sourcetype=cve_2026_151973_check
| spath findings{} output=f
| search f="CRITICAL*"
| stats count by host, f
```

## 2. SNMP SET traffic to EXTEND OIDs (network sensors / Zeek / Suricata EVE)

Suricata's `alert`/`snmp` eve events and Zeek's `snmp.log` (if `Snmp::analyze`
is enabled) both record the object IDs. Hunt for writes into the extend tree:

Zeek `snmp.log` (Zeek records PDU type as `GET`, `GETNEXT`, `SET`, ...):

```bash
# snmp.log columns include: ts,uid,id.orig_h,id.orig_p,...,request.pdu_type,requests
zcat snmp.log*.gz | awk -F'\t' '$0 ~ /SET/ && $0 ~ /1\.3\.6\.1\.4\.1\.2021\.100\.5/' 
```

Splunk (Zeek snmp via forwarder):

```spl
index=zeek sourcetype=bro:snmp pdu_type=SET
| eval extend_hit=match(oids, "^1\.3\.6\.1\.4\.1\.2021\.100\.5")
| where extend_hit
| table _time id.orig_h id.resp_h requests oids status
```

Suricata EVE JSON (if you decode SNMP; otherwise use the tripwire rules in
`detection/cve-2026-151973_snmp.rules` as the coarse net):

```spl
index=suricata event_type=alert signature_id IN (20261501,20261502,20261503)
| stats count by src_ip, dest_ip, signature
```

## 3. Microsoft KQL — snmpd spawning shells / odd children (Defender for Endpoint / Linux agents)

```kql
DeviceProcessEvents
| where FileName in~ ("sh","bash","dash","zsh","ksh","csh","tcsh")
| where ProcessCommandLine !has "script" // tune to your env
| summarize ShellSpawn=count() by DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, bin(Timestamp, 1h)
| where InitiatingProcessFileName has "snmpd"
```

Broaden to any snmpd child that is not a known-good `extend` script:

```kql
DeviceProcessEvents
| where InitiatingProcessFileName has "snmpd"
| where FileName !in~ ("sh","bash")  // whatever your approved extend scripts are
| project Timestamp, DeviceName, FileName, ProcessCommandLine, InitiatingProcessFileName
```

## 4. Plain grep/jq on raw logs

snmpd syslog (default logs to syslog facility daemon/local0 depending on distro):

```bash
# Any SET-ish activity, extend hits, or VACM rejections
zgrep -hEi 'snmpd' /var/log/syslog* /var/log/messages* 2>/dev/null \
  | grep -Ei 'set|extend|nsExtend|vacm|write|notifiable' \
  | sort | uniq -c | sort -rn | head -50
```

auditd (if you log execve):

```bash
ausearch -x /usr/sbin/snmpd --interpret 2>/dev/null | grep -E 'comm=(sh|bash|dash)'
# or from the ausearch of everything:
grep -h 'exe="/usr/sbin/snmpd"' /var/log/audit/audit.log* | grep -E 'sh|bash'
```

jq over an exported process-creation JSON feed (parent == snmpd):

```bash
jq -r 'select(.parent_image // .ParentImage | test("snmpd$")) | [.timestamp, .image // .Image, (.process_command_line // .CommandLine // "")] | @tsv' process_events.json
```

## 5. "Silent VACM drop" behavioral canary (best early signal)

On a **healthy** agent, VACM rejects writes from read-only communities. If you
have a monitoring host you trust, a read-only community should get
`authorizationError` on any write. Two ways to canary this from your own
monitoring box (defensive, against your own infrastructure only):

1. Configure a read-only community in snmpd.conf and watch snmpd logs for
   `authorizationError`/`notWritable` when your scanner attempts a benign SET
   to a scratch OID. If the agent instead **accepts** the SET, the VACM module
   is missing → treat as vulnerable build.
2. Watch for `nsExtendConfigTable` reads succeeding from hosts that should not
   have SNMP access at all — that alone proves VACM is not filtering.

## 6. What "clean" looks like

- Inventory shows every snmpd ≤ 5.9.x distro package or ≥ 5.10.rc2, none in
  5.10.pre2/5.10.rc1.
- No SNMP SET traffic to 1.3.6.1.4.1.2021.100.5.\* from untrusted sources.
- No snmpd → shell child processes outside approved `extend` entries.
- UDP 161/162 reachable only from known monitoring IPs (check_exposure.sh
  `ss` output + firewall inventory agree).

## Caveats

- Public PoC exists (github.com/googlesky/CVE-2026-151973, per Sploitus and the
  investigation notes) but NVD shows `known_exploited: false` and the CVE is
  **not** in CISA KEV as of 2026-12-14. No in-the-wild exploitation confirmed
  from the material available.
- No distro vendor advisory (RH/Debian/Ubuntu/SUSE) found for this CVE yet;
  distro packages (e.g. Debian 5.9.4+dfsg) appear outside the vulnerable
  version range, but verify each vendor's build flags for VACM inclusion —
  the bug class is "security module silently dropped at build time", so
  backported/patched distro builds should be checked, not assumed.
