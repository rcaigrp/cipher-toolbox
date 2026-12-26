# Hunt queries — CVE-2026-160205 (dots.ocr batch Gradio demo, unauthenticated RCE)

Everything here is defensive and read-only. Nothing in this file queries,
scans or touches a remote system.

**Before you start, know what you are hunting for.** The vulnerable surface is
`demo/demo_gradio_batch.py` in a dots.ocr checkout: a Gradio "advanced script"
panel whose text is passed to `exec()` with a `_safe_builtins()` allow-list that
is escapable through object introspection. The app binds `0.0.0.0` with no
authentication. There is **no fixed release upstream** — the file has not been
modified since it was added — so any copy you find is unpatched until you
rebind it or take it down. There are **no published IOCs** for this CVE; every
query below is home-grown and built from the exposure and execution shape, not
from vendor indicators.

---

## 1. Splunk SPL

### 1a. Who is POSTing Python to a Gradio script panel?

Gradio sends the user's script in a JSON body to `/run/<fn>` (or `/queue/join`
when streaming). Look for introspection markers in the request.

```spl
index=proxy OR index=panw OR index=zeek_http OR sourcetype="stream:http"
  (uri="*/run/*" OR uri="*/queue/join")
  http_method=POST
  (raw="*__class__*" OR raw="*__globals__*" OR raw="*__builtins__*"
   OR raw="*__subclasses__*" OR raw="*__mro__*")
| stats count min(_time) as first max(_time) as last
        values(uri) as uris values(src_ip) as sources
        values(user_agent) as ua
  by dest host
| convert ctime(first) ctime(last)
| sort - count
```

Tune: drop the marker list to only `__class__` + `__globals__` if you see too
much benign traffic; keep `__subclasses__` if you want the classic escape path.

### 1b. Which hosts are even serving the demo?

```spl
index=proxy OR index=* sourcetype="stream:http"
  (uri="*/config" OR uri="/" OR uri="*/assets/*")
  (raw="*gradio*" OR raw="*Gradio*")
| stats count dc(uri) as uris min(_time) as first max(_time) as last by dest src_port
| search src_port=7860 OR src_port=7861
| sort - count
```

### 1c. Command execution as the demo user (the outcome that matters)

```spl
index=endpoint sourcetype="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
  (ParentImage="*python.exe" OR ParentCommandLine="*demo_gradio_batch*" OR ParentCommandLine="*gradio*")
  (Image="*\\cmd.exe" OR Image="*\\powershell.exe" OR Image="*\\wscript.exe"
   OR Image="*\\certutil.exe" OR Image="*\\bitsadmin.exe" OR Image="*\\curl.exe")
| table _time Computer ParentImage ParentCommandLine Image CommandLine User
| sort - _time
```

Linux equivalent (auditd):

```spl
index=audit sourcetype=linux_audit exe="/usr/sbin/auditd" type=EXECVE
  (a0="*demo_gradio_batch*" OR a0="*gradio*" OR ppid=*)
  (a0="*/bin/sh" OR a0="*/bin/bash" OR a0="*curl*" OR a0="*wget*" OR a0="*nc*")
| table _time host a0 a1 a2 a3 exe
| sort - _time
```

### 1d. Credential access after execution

```spl
index=endpoint (sourcetype="WinEventLog:Sysmon" EventCode IN (11,2))
  OR index=audit type=SYSCALL
  (TargetFilename="*/.ssh/id_*" OR TargetFilename="*/.aws/credentials"
   OR TargetFilename="*/.kube/config" OR TargetFilename="*/.bash_history"
   OR TargetFilename="*\\.git-credentials")
  (Image="*python*" OR ParentImage="*python*")
| stats count by host User Image TargetFilename
```

### 1e. Outbound connections from the demo host that were not there before

```spl
index=netflow OR index=zeek_conn
  dest_port IN (443, 80, 8443, 4444, 1337, 9001)
  (user="*gradio*" OR process="*python*")
| eventstats sum(bytes) as total by src_ip dest_ip
| where total > 1000000
| stats sum(bytes) as bytes dc(dest_ip) as dests by src_ip user process
| sort - bytes
```

---

## 2. Microsoft KQL (Defender XDR / Sentinel)

### 2a. Gradio demo process spawning a shell

```kql
DeviceProcessEvents
| where FileName has_any ("python.exe", "pythonw.exe", "gradio.exe")
   or InitiatingProcessFileName has_any ("python.exe", "pythonw.exe")
   or InitiatingProcessCommandLine has_any ("demo_gradio_batch", "gradio")
| where FileName has_any ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
                          "cscript.exe", "mshta.exe", "certutil.exe", "bitsadmin.exe")
   or ProcessCommandLine has_any ("Invoke-WebRequest", "IEX", "DownloadString",
                                  "-enc ", "-EncodedCommand")
| project Timestamp, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, FileName, ProcessCommandLine, AccountName
| order by Timestamp desc
```

### 2b. Credential / key material touched by a Python process

```kql
DeviceFileEvents
| where FolderPath has_any (@".ssh", @"\.aws", @".kube", @".azure", @".gnupg")
   or FileName has_any ("id_rsa", "id_ed25519", "credentials", ".git-credentials")
| where InitiatingProcessFileName has_any ("python.exe", "pythonw.exe")
   or InitiatingProcessCommandLine has_any ("gradio", "demo_gradio_batch")
| project Timestamp, DeviceName, FolderPath, FileName, ActionType,
          InitiatingProcessFileName, InitiatingProcessCommandLine, AccountName
| order by Timestamp desc
```

### 2c. The exposure itself — a demo bound to a non-loopback address

```kql
DeviceProcessEvents
| where ProcessCommandLine has_any ("demo_gradio_batch", "gradio run", "gradio demo")
| where ProcessCommandLine has "--server-name"
   or ProcessCommandLine has "--share"
   or ProcessCommandLine has "0.0.0.0"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc
```

### 2d. Listening socket on the demo port from a non-loopback bind

```kql
DeviceNetworkEvents
| where LocalPort in (7860, 7861)
| where LocalIP !in ("127.0.0.1", "::1")
| summarize FirstSeen=min(Timestamp), LastSeen=max(Timestamp),
            Connections=dcount(RemoteIP), InitiatingProcesses=dcount(InitiatingProcessFileName)
            by DeviceName, LocalIP, InitiatingProcessFileName
| order by Connections desc
```

### 2e. External access to the demo (requires web traffic telemetry)

```kql
UrlClickEvents union CloudAppEvents
| where RequestUrl has_any (":7860", "/run/", "/queue/join", "/config")
| where ActionType has_any ("AccessDenied", "UrlVisited")   // adjust to your schema
| project Timestamp, AccountUpn, RequestUrl, ActionType, NetworkMessage
```

---

## 3. Plain grep / jq / shell (on a host you own)

### 3a. Find unpatched copies of the demo on a machine

```bash
# read-only; same thing check_exposure.py does, but hand-rolled
find / -xdev \( -name 'demo_gradio_batch.py' -o -name 'demo_gradio*.py' \) \
     -not -path '*/.git/*' 2>/dev/null | while read -r f; do
  printf '%s\n' "$f"
  grep -n 'server_name\|_safe_builtins\|exec(code' "$f" | sed 's/^/    /'
done
```

### 3b. Is anything listening where it should not be?

```bash
# Gradio default port, any non-loopback bind
ss -tulnp 2>/dev/null | awk '$5 !~ /^(127\.0\.0\.1|\[::1\]|::1)/ {print}' \
  | grep -E ':(7860|7861)\b' || echo "no non-loopback listener on 7860/7861"

# every non-loopback listener, for a wider sweep
ss -tulnpH 2>/dev/null | awk '$4 !~ /^(127\.|::1|\[::1\])/ {print $1, $5, $6}'
```

### 3c. Processes running the demo and what they were started with

```bash
for p in /proc/[0-9]*; do
  cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null)
  case "$cmd" in
    *demo_gradio_batch*|*gradio*)
      printf 'pid=%s user=%s\n  cmd=%s\n' \
        "$(basename "$p")" "$(stat -c %U "$p" 2>/dev/null)" "$cmd" ;;
  esac
done
```

### 3d. Grep web/proxy logs for script-panel traffic

```bash
# Apache/nginx combined log format; adjust the field positions to your log
zgrep -hE '"(POST|PUT) /(run/|queue/join)' /var/log/nginx/access.log* 2>/dev/null \
  | awk '{print $1, $4, $6, $7, $9}' | sort | uniq -c | sort -rn | head -50

# if you keep request bodies (ModSecurity, custom logging), look for the markers
zgrep -lE '__class__|__globals__|__subclasses__|__builtins__' \
      /var/log/modsec/*.log /var/log/nginx/*.log 2>/dev/null
```

### 3e. jq over a JSON audit log (e.g. WAF or EDR export)

```bash
# requests to the demo that carry introspection markers
jq -r 'select(.uri | test("^/(run/|queue/join)"))
       | select(.body // "" | test("__class__|__globals__|__subclasses__"))
       | [.ts, .src_ip, .method, .uri, .status] | @tsv' events.json 2>/dev/null \
  | sort | uniq -c | sort -rn | head

# distinct client IPs hitting the demo's config endpoint (recon)
jq -r 'select(.uri | test("/config")) | .src_ip' events.json 2>/dev/null \
  | sort | uniq -c | sort -rn
```

### 3f. YARA sweep of checkouts, images and backups

```bash
# requires yara; rules live in detection/yara/dots_ocr_gradio_batch.yar
yara -r detection/yara/dots_ocr_gradio_batch.yar /opt /home /srv 2>/dev/null
```

---

## 4. What "good" looks like

- No `demo_gradio_batch.py` on any host, or every copy has `server_name` set to
  `127.0.0.1` in **both** launch sites.
- No non-loopback listener on 7860/7861 from a host that is not supposed to run
  a demo.
- No Gradio process spawning shells, downloaders, or reading key material.
- No `/run/` or `/queue/join` POSTs from unauthenticated external sources.

If any of those fail, assume code execution as the demo user and rotate anything
that account can reach.
