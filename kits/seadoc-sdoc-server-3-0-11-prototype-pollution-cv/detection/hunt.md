# Hunt queries — CVE-2026-157897 (SeaDoc sdoc-server prototype pollution)

There are **no published IOCs** (no payloads, network signatures, or hashes).
These queries hunt the **behavioural fingerprint** of the CVE and its named
downstream chain. Adjust field names to your SIEM's schema.

Signals to hunt, in priority order:

1. `update-document` socket.io messages with `__proto__` / `constructor` /
   `prototype` in `path`, or non-integer path elements. Legitimate slate paths
   are integer indices only.
2. `set_node` / `insert_node` ops where a key is not an array index.
3. Post-patch: the vendor rejection line `Rejected unsafe document operations.`
   — each occurrence is a blocked attempt; count them and find the source user.
4. Downstream: anomalous SQL against SeaDoc/Seafile MySQL tables from the
   sdoc-server account; unexpected child process spawns from Seahub (the
   pickle-deser RCE path named in the CVE).

---

## Splunk SPL

### 1. Socket-level pollution attempt in app logs
```spl
index=linux sourcetype=*sdoc* OR sourcetype=*node* OR source=*/sdoc-server/*
("update-document" OR "set_node" OR "insert_node")
("__proto__" OR "constructor" OR "prototype")
| table _time host user source message
| sort -_time
```

### 2. Non-integer path elements (JSON-shaped lines)
```spl
index=linux sourcetype=*sdoc*
"\"path\":"
| rex field=_raw "\"path\":\[(?<path>[^\]]+)\]"
| eval bad=if(match(path, "\"[^\"]*\"|'[^\']*'"), "NON_INTEGER_PATH", "ok")
| search bad="NON_INTEGER_PATH"
| table _time host user message
```

### 3. Post-patch enforcement check (blocked attempts)
```spl
index=linux sourcetype=*sdoc* "Rejected unsafe document operations."
| stats count by host, user
| where count > 0
```

### 4. Downstream SQL anomaly (MySQL audit / general log)
```spl
index=mysql sourcetype=mysql:audit user IN ("seadoc","seafile","seahub")
("DROP TABLE" OR "CREATE TABLE" OR "ALTER TABLE" OR "LOAD_FILE" OR "INTO OUTFILE" OR "union select" OR "information_schema" OR "sleep(" OR "benchmark(")
| table _time host user db query
```

### 5. Seahub child-process spawn (auditd/execve or EDR process telemetry)
```spl
index=auditd OR index=*proc* (ParentImage="*seahub*" OR ParentImage="*seahub-worker*" OR ParentImage="*gunicorn*")
(Image="*/sh" OR Image="*/bash" OR Image="*/dash" OR Image="*/curl" OR Image="*/wget" OR Image="*/python*" OR Image="*/perl" OR Image="*/nc")
CommandLine="*-c*"
| table _time host User ParentImage Image CommandLine
```

---

## Microsoft KQL (Sentinel / Defender for Endpoint)

### 1. Process spawn from Seahub tree (DeviceProcessEvents)
```kql
DeviceProcessEvents
| where FileName in~ ("sh","bash","dash","zsh","curl","wget","python","python3","perl","nc","ncat")
| where ProcessVersionInfoOriginalFileName !contains "seahub"
| where InitiatingProcessFileName in~ ("seahub","seahub-worker","gunicorn","node")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, ProcessCommandLine, Account
```

### 2. Web/app log pollution attempt (AppRequests / AppSystemEvents or a custom log)
```kql
let markers = dynamic(["__proto__","constructor","prototype"]);
commonsecurityevents
| where TimeGenerated > ago(14d)
| where RawData has "update-document" or RawData has "set_node" or RawData has "insert_node"
| where RawData has_any (markers)
| project TimeGenerated, Computer, ProcessName, RawData
```

### 3. Post-patch rejection count (custom log ingested from sdoc-server)
```kql
sdoc_server_logs
| where RawData has "Rejected unsafe document operations."
| summarize BlockedAttempts = count() by bin(TimeGenerated, 1h), Computer
| order by TimeGenerated desc
```

### 4. MySQL anomaly (Azure MySQL audit / custom MySQL audit table)
```kql
MySqlAuditLogs
| where UserPrincipalName in~ ("seadoc","seafile","seahub")
| where Statement has_any ("DROP TABLE","CREATE TABLE","ALTER TABLE","LOAD_FILE","INTO OUTFILE","union select","information_schema","sleep(","benchmark(")
| project TimeGenerated, Computer, UserPrincipalName, DatabaseName, Statement
```

---

## Plain grep / jq (on-host, no SIEM)

### Log grep for pollution markers in sdoc-server logs
```bash
grep -RniE '__proto__|constructor|prototype' /var/log/seadoc/ /opt/seadoc/logs/ 2>/dev/null \
  | grep -E 'update-document|set_node|insert_node'
```

### Post-patch enforcement check
```bash
grep -Rn 'Rejected unsafe document operations.' /var/log/seadoc/ 2>/dev/null | wc -l
```

### jq over saved socket.io request captures (one JSON message per line)
```bash
# Non-integer path elements in slate ops
jq -c 'select(.path? and ([.path[] | select(type != "number")] | length > 0))' requests.jsonl 2>/dev/null

# Dangerous keys anywhere in the message payload
jq -c 'select(. | tostring | test("__proto__|\"constructor\"|\"prototype\""))' requests.jsonl 2>/dev/null

# set_node / insert_node with a string key in the path
jq -c 'select((.op == "set_node" or .op == "insert_node") and any(.path[]; type == "string"))' requests.jsonl 2>/dev/null
```

### Downstream: process spawn check on the Seafile host
```bash
# Any sh -c under a seahub/sdoc/node process right now
ps -eo pid,ppid,user,comm,args | grep -E 'seahub|sdoc|node' | grep -v grep
# Then for each PID, list children:
for p in $(pgrep -f 'seahub|sdoc-server'); do ps --ppid "$p" -o pid,comm,args; done
```
