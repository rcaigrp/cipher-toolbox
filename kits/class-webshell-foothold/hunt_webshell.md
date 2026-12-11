# Hunt queries - webshell foothold class

Class hunting means asking: *could someone have left a file here, and could a web process
have run something?* Both questions are answerable without knowing which CVE was used.

---

## A. On-host: find served-but-scriptable files (Linux)

Find script files inside web roots that are newer than the last deploy, or that are owned
by the service account rather than by the packaging system.

```bash
# 1. Everything under the web roots that looks executable-as-code, newest first.
find /var/www /srv/www /usr/share/nginx/html -type f \
  \( -name '*.php' -o -name '*.phtml' -o -name '*.php5' -o -name '*.jsp' \
     -o -name '*.jspx' -o -name '*.py' -o -name '*.pl' -o -name '*.cgi' -o -name '*.sh' \) \
  -printf '%T@ %TY-%Tm-%Td %TH:%TM %u:%g %m %s %p\n' 2>/dev/null | sort -rn | head -50

# 2. Files in web roots NOT owned by root or the package owner (a classic webshell tell).
find /var/www /srv/www -type f -user www-data -name '*.php' 2>/dev/null

# 3. Served directories that are writable by the service account = the class precondition.
for d in /var/www /srv/www /usr/share/nginx/html; do
  [ -d "$d" ] || continue
  find "$d" -maxdepth 3 -type d -writable -user www-data -print
done

# 4. Package verification: any web-root file the package manager says is not supposed to be there.
#    (Debian/Ubuntu)
dpkg -S /var/www 2>/dev/null | head
debsums -c 2>/dev/null | head

# 5. Very small scripts with a single very long line - common obfuscation shape.
find /var/www -type f -size -20k -exec awk 'length($0)>500 {print FILENAME": long line "NR; exit}' {} \; 2>/dev/null
```

## B. On-host: Windows / IIS

```powershell
# 1. Script files in the web roots modified in the last 30 days.
$roots = @('C:\inetpub\wwwroot')
Get-ChildItem -Path $roots -Recurse -Include *.aspx,*.ashx,*.asmx,*.ashx,*.config,*.php,*.jsp `
  -ErrorAction SilentlyContinue |
  Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-30) } |
  Select-Object LastWriteTime, Length, @{n='Owner';e={try{(Get-Acl $_.FullName).Owner}catch{'?'}}}, FullName |
  Sort-Object LastWriteTime -Descending

# 2. Handler mappings that should not exist (WebDAV, ASP on static dirs).
Import-Module WebAdministration
Get-WebHandler | Where-Object { $_.Path -like '*/*' } | Select-Object Path, Verb, Type | Sort-Object Path

# 3. Files created by w3wp's account rather than by an admin/deploy identity.
Get-ChildItem C:\inetpub\wwwroot -Recurse -File |
  Where-Object { (Get-Acl $_.FullName).Owner -notmatch 'Administrators|DOMAIN\\svc_deploy' } |
  Select-Object FullName, LastWriteTime
```

## C. Splunk (process + file + web)

```spl
index=endpoint (Image="*\\w3wp.exe" OR Image="*\\httpd.exe" OR Image="*\\php-cgi.exe" OR Image="*\\java.exe")
  (TargetFilename="*\\cmd.exe" OR TargetFilename="*\\powershell.exe" OR TargetFilename="*\\certutil.exe"
   OR TargetFilename="*/bin/sh" OR TargetFilename="*/bin/bash" OR TargetFilename="*/usr/bin/curl")
| stats count min(_time) as first max(_time) as last values(Image) as parent values(TargetFilename) as child by host, User
| sort -count
```

```spl
index=web sourcetype=*access*
  (uri_path="*.php" OR uri_path="*.jsp" OR uri_path="*.jspx" OR uri_path="*.aspx" OR uri_path="*.ashx")
| eval marker=if(match(uri_query,"(?i)(cmd|exec|eval|system|base64_decode|/bin/|powershell|certutil)"),1,0)
| stats sum(marker) as hits, count as requests, values(uri) as uris by clientip, uri_path
| where hits>0
| sort -hits
```

```spl
index=filemonitor (filepath="/var/www/*" OR filepath="/usr/share/nginx/html/*" OR filepath="C:\\inetpub\\wwwroot\\*")
  (action=created OR action=modified)
| `web_root_baseline_suppression`
| stats count values(action) as actions values(user) as writers by host, filepath
| where NOT isnotnull(deploy_window)
| sort -count
```

## D. Elastic KQL

```
process.parent.name:("w3wp.exe" or "httpd" or "php-fpm" or "java" or "node") and
process.name:("cmd.exe" or "powershell.exe" or "sh" or "bash" or "curl" or "certutil.exe")
```

```
url.path:((".php" or ".jsp" or ".jspx" or ".aspx" or ".ashx")) and
url.query:(*cmd=* or *exec=* or *eval=* or *base64_decode* or */bin/*)
```

```
file.path:("/var/www/**" or "/usr/share/nginx/html/**" or "C:\\inetpub\\wwwroot\\**") and
file.extend:"php"
```

## E. Triage runbook (in order, preserve before you remove)

1. **Confirm the file is served.** `curl -I http://127.0.0.1/<path>` from the box itself
   (loopback only). A 200 on a file you did not deploy is the finding.
2. **Preserve**: copy the file to an evidence dir with `stat` output, record inode,
   owner, mtime, ctime, and the surrounding directory listing. Do not delete yet.
3. **Find the write**: which process created it? (`auditd`, `inotifywait`, EDR file
   lineage, or `LastWriteTime` + web log correlation at that second).
4. **Find the use**: grep the web logs for requests to that exact path, and for the
   parameter names it uses. That gives you the attacker's other targets.
5. **Check for siblings**: run the same hunt on every host in the same tier, and on any
   host this one could reach. Webshells travel in pairs.
6. **Check for persistence beyond the file**: cron, systemd units, `authorized_keys`,
   IIS scheduled tasks, new local accounts, new app pool identities.
7. **Then** remove the file and rotate anything the process could read (app config,
   DB credentials, API tokens in the web root).
8. **Then** patch. Patching first and hunting later is how the second webshell appears.
