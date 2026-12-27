# Hunt queries — CVE-2026-160307 (Easypanel `/ws/containerShell` missing authorization)

What we are hunting: **a container shell that was opened without the right authorization**,
i.e. a low-privilege (or stolen) panel session that ended up running `docker exec` in a
container it should not reach. The observable is the *exec on the host*, not the HTTP
request, so these queries work even if your web logs are short-lived.

Replace `<panel_port>` (default 3000), `<panel_host>`, and your index names. All queries
are read-only.

---

## 1. Splunk SPL — `docker exec` spawned by the panel process tree

```spl
index=linux_perf sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" OR sourcetype="auditd"
  (Image="*/docker" OR Image="*/podman" OR process="docker" OR process="podman")
  ("exec" OR "-it" OR "--interactive")
  (ParentImage="*easypanel*" OR ParentProcess="*easypanel*" OR p_process="*easypanel*")
| eval ts=coalesce(_time,ctime)
| table ts host ParentImage ParentCommandLine Image CommandLine User
| sort - ts
```

Auditd variant (once the audit rule from `mitigate.py` → `auditlog` is in place):

```spl
index=linux_audit sourcetype=linux_audit (type=EXECVE OR type=SYSCALL) key=easypanel_exec
  (a0="exec" OR a1="exec" OR a2="exec")
| stats count min(_time) as first max(_time) as last by host a0 a1 a2 exe uid
| sort - count
```

## 2. Splunk SPL — panel access from a source you do not recognise

```spl
index=web sourcetype="access_combined" host="<panel_host>" uri="/ws/containerShell*"
| ip_to_geo(src_ip) | eval bot=if(match(user_agent,"(?i)(curl|python|go-http|nikto|masscan|zgrab)"),1,0)
| stats count min(_time) as first max(_time) as last values(user_agent) values(method) by src_ip geoip, bot
| sort - count
```

Correlate the panel user with the host exec:

```spl
index=web sourcetype="access_combined" uri="/ws/*"
| eval sid=if(isnotnull(session_id),session_id,clientip)
| stats values(uri) as uris values(user_agent) as ua min(_time) as first by sid src_ip
| where mvcount(uris)>1
```

## 3. Microsoft KQL — Windows-hosted panel / Docker Desktop

```kql
DeviceProcessEvents
| where FileName in~ ("docker.exe","podman.exe","kubectl.exe")
| where ProcessCommandLine has_any ("exec","--interactive","-it","/bin/sh","/bin/bash","pwsh")
| where InitiatingProcessFolderPath has "easypanel"
      or InitiatingProcessCommandLine has "easypanel"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFolderPath,
          InitiatingProcessCommandLine, FolderPath, ProcessCommandLine, SHA256
| order by Timestamp desc
```

Panel endpoint access from IIS/NGINX-for-Windows logs:

```kql
W3SWEmetheus_CL  // or your URL-logging table
| where Url has "/ws/containerShell"
| summarize Requests=count(), UAs=dynamic(make_set(UserAgent)), Clients=make_set(ClientIP)
          by bin(TimeGenerated,1h), Url
| order by TimeGenerated desc
```

## 4. Container-side — did someone land inside a container?

```spl
// docker daemon log / containerd: exec creation events
index=docker sourcetype="docker:daemon" ("ExecCreate" OR "exec" ) container_name="*"
| transaction container_name maxspan=10m
| search mvcount(command)>1 OR command="*/bin/sh*" OR command="*/bin/bash*"
| table _time container_name command user FromContainerId
```

## 5. Plain grep / jq — on the Easypanel host, no SIEM

```sh
# a) any docker exec in the last 24h of journald, with its parent
journalctl --since "-24h" --no-pager -o json 2>/dev/null \
  | jq -r 'select(.MESSAGE|test("docker( |$).*(exec|-it)"))  | "\(.["__MONOTONIC_TIMESTAMP"] // .__REALTIME_TIMESTAMP) \(.SYSLOG_IDENTIFIER) \(.MESSAGE)"'

# b) auditd trail (after installing the auditlog rule)
ausearch -k easypanel_exec --start today -i 2>/dev/null | grep -E 'comm="(docker|podman)"|exec'

# c) nginx/Caddy access log: who hit the container shell
zgrep -h "/ws/containerShell" /var/log/nginx/*access*.log* 2>/dev/null \
  | awk '{print $1, $4, $6, $7, $12}' | sort | uniq -c | sort -rn | head -50

# d) every websocket path actually seen (baseline for your allowlist)
zgrep -h -oE '"?/ws/[A-Za-z0-9/_-]+' /var/log/nginx/*access*.log* 2>/dev/null \
  | sort | uniq -c | sort -rn

# e) containers that exist and would be reachable by an exec
docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}'

# f) which local users can reach the panel port right now
ss -tnp state established "( sport = :<panel_port> )" 2>/dev/null
```

## 6. What a real hit looks like vs. noise

| Signal | Verdict |
| --- | --- |
| `docker exec` whose parent is the panel process, user is a low-priv panel account | Treat as compromise until proven otherwise; the panel should not fork an interactive shell |
| `/ws/containerShell` from a non-allowlisted IP with a script user-agent | Probe or exploitation attempt; check the panel account that was authenticated |
| `/ws/containerShell` from an admin IP, matching a support ticket | Expected use; still record it — this endpoint is the blast radius |
| `docker exec` from an sshd session | Normal operator activity |
| `docker exec` from cron/systemd with no change ticket | Suspicious persistence path |

## 7. Retention notes

The web-log side of this hunt expires fast on many stacks. Before you start: extend
retention on the Easypanel vhost access log to at least 90 days, and enable process
accounting (`auditd` rule in `mitigate.py`) so the host side is reconstructable.
