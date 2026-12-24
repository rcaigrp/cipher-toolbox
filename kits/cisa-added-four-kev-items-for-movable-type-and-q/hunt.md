# Hunt queries — CISA KEV 2026-12-23 (Movable Type / Quantum CatDV)

Assumptions stated up front: no IOCs (IPs, hashes, domains) were published by
CISA, Quantum, Six Apart or THN for this activity. No public PoC was confirmed.
Everything below hunts **behavior** and **vendor-named artifacts**
(`mt-wizard.cgi`, `mt-data-api.cgi`, unexpected accounts, unexpected file
writes), not attacker infrastructure.

Fixed versions (for scoping "who is exposed"):

| Product | Fixed in | For |
|---|---|---|
| Movable Type / PowerCMS | 9.3.3 / 9.0.13 / 8.8.9 (2026-12-22) | CVE-2026-144980, CVE-2026-139968, CVE-2026-154040, CVE-2026-150519 |
| Movable Type / PowerCMS | 9.3.2 / 9.0.12 / 8.8.8 (2026-12-01) | CVE-2026-125615 (mt-wizard.cgi) |
| Quantum CatDV Server | 10.8.1 | CVE-2026-156441, CVE-2026-156442 |

---

## 1. Web server access logs — Movable Type (plain grep / zgrep)

Requests to the install wizard (CVE-2026-125615, KEV). ANY hit post-install
is suspicious — the file should not be reachable.

```bash
zgrep -hE 'mt-wizard\.cgi' /var/log/apache2/access.log* /var/log/nginx/access.log* 2>/dev/null \
  | awk '{print $1, $4, $6, $7, $9}' | sort | uniq -c | sort -rn | head -50
```

Requests to the Data API (CVE-2026-144980 KEV + related issues):

```bash
zgrep -hE 'mt-data-api\.cgi' /var/log/*/access.log* 2>/dev/null \
  | awk '$9 ~ /^(200|401|403)$/ {print $1, $4, $7, $9}' | sort | uniq -c | sort -rn | head -50
```

Suspicious query strings against MT endpoints (SQLi / command-injection
metacharacters — generic, tune to baseline):

```bash
zgrep -hiE 'mt-(wizard|data-api|upgrade|check)\.cgi' /var/log/*/access.log* 2>/dev/null \
  | grep -iE "(union(%20|\+)%{0,1}select|%27|%3B|;|\||\$\(|`|%60|/bin/|cmd=|exec|system\(|sleep\(|information_schema)" \
  | head -100
```

jq on JSON access logs (e.g. nginx JSON / ELK export):

```bash
jq -r 'select(.uri // .request_uri // "" | test("mt-wizard\\.cgi")) |
       [.time_local // .timestamp, .remote_addr, .method, .uri, .status] | @tsv' \
   /var/log/nginx/access.json 2>/dev/null | head -50
```

## 2. Splunk SPL

```spl
index=panw OR index=windows OR sourcetype="access_combined" OR sourcetype="suricata"
( "mt-wizard.cgi" OR "mt-data-api.cgi" )
| stats count min(_time) as first max(_time) as last
  by src_ip uri path status http_user_agent
| sort - count
```

CatDV SQLi-class traffic (generic; expect tuning):

```spl
sourcetype="stream:http" OR sourcetype="pan:webserver"
| search ( uri="*user*" OR uri="*api*" OR uri="*login*" )
  ( uri="*union*select*" OR uri="*information_schema*" OR uri="*sleep(*" OR uri="*benchmark(*" )
| table _time src_ip uri http_user_agent action
| sort - _time
```

CatDV new-admin hunt (if CatDV logs to a SIEM — adjust field names to your
CatDV deployment):

```spl
index=catdv ("create user" OR "add user" OR "user created" OR "account")
| stats count values(user) as usernames by host src_ip
| where NOT match(usernames, "(?i)^(admin|service)$")
```

## 3. Microsoft KQL (Windows hosts / Defender for Identity)

Unexpected local account creation (the CatDV chain creates admin accounts):

```kql
SecurityEvent
| where TimeGenerated > ago(30d)
| where EventID == 4720
| extend NewAccount = tostring(TargetUserSid), Subject = SubjectUserName
| where isnempty(NewAccount)
| project TimeGenerated, Computer, Subject, NewAccount, TargetAccount = TargetSid
| order by TimeGenerated desc
```

Defender for Identity — new accounts and privileged group additions:

```kql
IdentityInfo
| where LogonType == "AccountCreated" or AdditionalFields contains "admin"
| project TimeGenerated, AccountName, AccountUPN, EventName, DeviceName
```

Sysmon file writes by a service account into web/app directories (the
"write files" leg of the reported chain):

```kql
Event
| where TimeGenerated > ago(14d)
| where Provider == "Microsoft-Windows-Sysmon" and EventID == 11
| extend F = tostring(TargetFilename)
| where F endswith ".jsp" or F endswith ".jspx" or F endswith ".php" or F endswith ".war"
| where FolderPath contains @"\" and (FolderPath contains @"www" or FolderPath contains @"catdv" or FolderPath contains @"tomcat" or FolderPath contains @"temp")
| project TimeGenerated, Computer, FolderPath, F, User = InitiatingProcessAccountName
```

## 4. Linux hosts — account and file-write hunt

CatDV on Linux runs as a service user; hunt accounts created since the
exploitation window (December 2026) and files written by the service account:

```bash
# Accounts created/modified recently (local shadow + passwd):
sudo awk -F: '($3 >= 1000)' /etc/passwd
sudo lastlog | tail -20
sudo grep -E 'useradd|usermod|groupadd' /var/log/auth.log* 2>/dev/null | tail -50

# Files the CatDV/MT service account touched recently in web roots:
SVC=$(ps -eo user,comm | grep -iE 'catdv|tomcat|java' | awk '{print $1}' | sort -u)
for u in $SVC; do
  find /var/www /srv/www /opt /tmp /var/tmp -newermt '2026-12-01' -user "$u" -type f 2>/dev/null | head -50
done

# Scan web roots for the kit's YARA rules:
# yara -r memrules/catdv_mt_webshell.yar /var/www /srv/www /opt /tmp /var/tmp
```

## 5. What "hit" looks like, per source

- **CatDV (THN/Uptycs reporting):** unauthenticated account creation
  (CVE-2026-156441) then SQL injection (CVE-2026-156442) used to create admin
  accounts and write files. Hunt = unexpected admin accounts + unexpected
  files in the server tree. No file names/paths were published.
- **Movable Type (vendor advisory 2026-12-01 + KEV):** Six Apart's own
  guidance is to review access logs for requests to `mt-wizard.cgi`. Any
  external 200-response to that script on a production install is a
  compromise indicator until proven otherwise.
