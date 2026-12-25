# Hunt queries — CVE-2026-159640 (Dokploy patch filePath command injection / path traversal)

Adapt field names, sourcetypes and indices to your environment. All queries are
read-only searches for evidence of exploitation or pre-exploitation staging.

## 1. Splunk SPL — Dokploy patch API calls with suspicious filePath

```spl
(index=dokploy OR sourcetype=dokploy:api OR sourcetype=nginx:access)
  ("patch.create" OR "saveFileAsPatch" OR uri="*patch*")
  ("filePath")
  ( "../" OR "$(" OR "`" OR "%24(" OR "%60" OR "&&" OR "%26%26" OR "||" OR "%3B" OR ";" OR "|")
| rex "filePath[\"':= ]+(?<fp>[^\",}]+)"
| where isnotnull(fp)
| eval suspicious = match(fp, "(\.\.|\\$\(|`|;|\||&&|\|\|)")
| where suspicious = true()
| table _time, src_ip, user, uri, fp
| sort -_time
```

## 2. Splunk SPL — shell children of Dokploy deploy processes (endpoint/auditd data)

```spl
(index=endpoint OR sourcetype=auditd OR sourcetype=WinEventLog:Sysmon EventCode=1)
  (parent_process="*dokploy*" OR parent_command="*patch*deploy*" OR grandparent_command="*dokploy*")
  (process="sh" OR process="bash" OR process="dash" OR process="zsh" OR process="cmd" OR process="powershell*")
  (command_line="$(" OR command_line="`" OR command_line="&&" OR command_line="/dev/tcp/" OR command_line="base64 -d")
| table _time, host, user, parent_process, process, command_line
| sort -_time
```

## 3. Microsoft KQL ( Defender for Endpoint / Sentinel process data )

```kql
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (ProcessVersionInfoCompanyName contains "Dokploy"
         or InitiatingProcessFolderPath contains "dokploy"
         or InitiatingProcessCommandLine contains "dokploy")
| where FileName in~ ("sh", "bash", "dash", "zsh", "cmd.exe", "powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("$(", "`", "&&", "/dev/tcp/", "base64 -d", "curl |", "wget |")
| project Timestamp, DeviceName, InitiatingProcessCommandLine, FileName, ProcessCommandLine, AccountName
| order by Timestamp desc
```

## 4. Microsoft KQL — file writes outside the app code directory during deploy windows

```kql
DeviceFileEvents
| where Timestamp > ago(30d)
| where InitiatingProcessCommandLine has "dokploy" or InitiatingProcessCommandLine has "patch"
| where not(FolderPath startswith "/opt/dokploy/compose/")   // adjust to your app code roots
   and not(FolderPath startswith "/api/keys/")               // adjust as needed
| where FileName endswith ".sh" or FileName endswith ".service" or FileName endswith ".bashrc"
      or FileName endswith ".ssh/authorized_keys"
| project Timestamp, DeviceName, FolderPath, FileName, InitiatingProcessCommandLine, AccountName
| order by Timestamp desc
```

## 5. grep over Dokploy access logs (plain, on the Dokploy host)

```bash
# patch-related requests whose payload mentions filePath with suspicious characters
zgrep -hEi 'patch' /var/log/dokploy/*.log 2>/dev/null | \
  grep -E 'filePath' | \
  grep -E '(\.\.|%2e%2e|\$\(|`|%60|;|%3b|\||%7c|&&|%26%26|\|\|)'

# deployment log lines applying patches, for manual review
grep -hEi 'applyPatch|apply patch|generateApplyPatches' /var/log/dokploy/*.log 2>/dev/null
```

## 6. jq over an exported Dokploy database / backup dump (patch table review)

If you have a read-only export of the Dokploy database (e.g. JSON backup of patches):

```bash
# flag any stored patch whose filePath carries traversal or shell metacharacters
jq -r '.patches[]? | select((.filePath // "") | test("(\\.\\.|\\$\\(|`|;|\\||&&|\\|\\|)")) |
       [.id, .serviceId, .filePath] | @tsv' patches.json

# same check straight against a Postgres dump, read-only:
# psql -c "SELECT id, \"serviceId\", \"filePath\" FROM patch
#          WHERE \"filePath\" ~ '(\.\.|\$\(|`|;|\||&&)' ;"
```

## 7. journalctl — Dokploy service logs (systemd host install)

```bash
journalctl -u dokploy --since "-30d" --no-pager 2>/dev/null | \
  grep -Ei 'patch' | \
  grep -Ei '(\.\.|%2e%2e|\$\(|`|%60|;|%3b|\||%7c|&&|%26%26|\|\|)'
```

## Triage notes

- A hit on queries 1/5/7 with `../`, `$(`, backticks or `;` is **high priority**: treat the
  account as compromised until proven otherwise, and assume host-level command execution.
- Queries 2/4 tell you what actually ran after the deploy; pivot from the command line to
  anything it downloaded, wrote, or connected to.
- On patched (>= 0.31.1) instances, these same patterns in logs are still worth reviewing as
  general reconnaissance, but they are blocked at the command-generation layer.
