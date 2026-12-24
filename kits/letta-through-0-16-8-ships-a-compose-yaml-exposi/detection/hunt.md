# Hunt queries — Letta legacy compose.yaml exposure cluster
# CVE-2026-150649 / CVE-2026-77936 / CVE-2026-77937 / CVE-2026-77938
#
# Everything here is defensive: search YOUR logs and YOUR fleet for the
# exposure window (first deploy of the legacy letta/letta compose -> migration
# to the new app-server image, EOL 2026-12-08). No IOC list (IPs/hashes) is
# published for this config-flaw cluster; host/log behaviour is the surface.

## 1. Splunk SPL

### 1a. Postgres: logins as the default 'letta' superuser (CVE-2026-150649)
```spl
index=postgresql sourcetype=postgres:log
("authentication succeeded" OR "COMPLETED" OR "login was successful")
user=letta
| stats count min(_time) as first max(_time) as last by client_addr user database
| sort -count
```

### 1b. Postgres: COPY ... FROM/TO PROGRAM execution (OS command primitive)
```spl
index=postgresql sourcetype=postgres:log
COPY PROGRAM
| table _time user database client_addr message
| sort -_time
```
Anything here is critical: it means someone ran OS commands as the DB superuser.

### 1c. Letta server: requests to unauthenticated admin / tools-run routes
```spl
index=proxy OR index=web sourcetype=*access*
(uri_path="/v1/admin/*" OR uri_path="/v1/tools/run")
| stats count by src_ip uri_path http_method status
| where NOT (match(src_ip, "^10\.|^192\.168\.|^172\.(1[6-9]|2[0-9]|3[01])\."))
```
Tune the private-range filter to your addressing; the point is to find
external/unexpected sources hitting these paths.

### 1d. Letta server: forged x-letta-user-id headers (CVE-2026-77937)
```spl
index=proxy sourcetype=*http*
"x-letta-user-id"
| table _time src_ip uri http_user_agent x-letta-user-id
```

### 1e. Fleet inventory: which hosts still run the legacy image
```spl
| tstats `security_content_summariesonly` count min(_time) as first max(_time) as last
  from datamodel=Endpoint.Processes where Processes.process_name="dockerd" OR Processes.parent_process="docker"
  OR Processes.process IN ("*letta/letta*")
| search process="*letta/letta*"
| stats count by dest host
```
(Replace with your container-inventory sourcetype, e.g. docker events or an
asset feed, if you have one.)

## 2. Microsoft KQL (Defender for Containers / Azure Diagnostics)

### 2a. Container image inventory: legacy letta image running anywhere
```kql
ContainerInventory
| where Image has "letta/letta"
| project TimeGenerated, Computer, Image, ImageMD5
```

### 2b. Process creation: docker/compose launches referencing the legacy stack
```kql
DeviceProcessEvents
| where FileName has_any ("docker", "docker-compose", "dockerd")
| where ProcessCommandLine has "letta"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
```

### 2c. Network: inbound connections to published DB/API ports on Letta hosts
```kql
DeviceNetworkEvents
| where RemotePort in (5432, 8283)
| where InitiatingProcessFileName !in ~("^postgres$", "^pgbouncer$")
| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemotePort, ActionType
```

### 2d. Postgres audit log (if shipped to Log Analytics)
```kql
AzureDiagnostics
| where ResourceProvider == "MICROSOFT.POSTGRESQL" or Category == "PGSQL"
| where Log_s has_any ("COPY", "PROGRAM", "letta")
| project TimeGenerated, Log_s
```

## 3. Plain grep / jq (host-level triage)

### 3a. Postgres logs on the DB host
```bash
# Default-credential logins (adjust log path)
grep -Ei 'authentication succeeded|COMPLETED' /var/log/postgresql/postgresql-*.log \
  | grep -w letta

# COPY ... PROGRAM (the OS-command tell)
grep -Ei 'copy.*program' /var/log/postgresql/postgresql-*.log
```

### 3b. Letta server access log (if behind a proxy or app log)
```bash
# Unauthenticated hits to sensitive routes
grep -E '(/v1/admin/|/v1/tools/run)' /var/log/letta/*.log

# Forged tenant header
grep -i 'x-letta-user-id' /var/log/letta/*.log
```

### 3c. Docker on the host: is the legacy container running / exposing 5432?
```bash
# Containers from the legacy image
docker ps -a --format '{{.Names}} {{.Image}} {{.Ports}}' | grep -i 'letta/letta'

# What is actually published on 5432 / 8283
docker ps --format '{{.Names}} {{.Ports}}' | grep -E '5432|8283'

# The vulnerable compose file on disk (read-only inspection)
grep -RniE 'POSTGRES_(USER|PASSWORD).{0,4}letta|5432:5432|LETTA_PG_PORT' \
  ~/ /opt/ /srv/ 2>/dev/null | grep -v '/kits/'
```

### 3d. jq over a JSON access-log export
```bash
# Requests to sensitive routes from non-private sources
jq -r 'select(.uri | test("^/v1/(admin/|tools/run)"))
       | [.time, .remote_addr, .method, .uri, .status] | @tsv' access.json \
  | grep -vE '^(.*\s)(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'
```

## 4. What "confirmed compromise" looks like (post-hoc triage checklist)

- Any hit on 1b / 3a-COPY → treat as OS command execution on the DB container:
  isolate host, snapshot, rotate ALL secrets the server stored, rebuild from the
  new hardened image.
- Any hit on 1a from an unexpected source → cross-tenant read/write likely;
  audit agents/messages for tampering (the public PoC walkthrough mutated agent
  names, e.g. appending `-PWNED` — check for mutated rows, but do not rely on
  that marker alone).
- Any hit on 1c/1d → server was reachable unauthenticated; assume all tenants'
  data read.
- No hits anywhere → still migrate (legacy server is EOL, no patch is coming).
