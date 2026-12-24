# Hunt queries — DrayTek Vigor2960 mainfunction.cgi command-injection trio

Run these against whatever log source you have (web-server / CGI access logs, a WAF,
a reverse proxy, or Suricata/EVE JSON in front of the router admin interface). These are
**hunt/detection queries**, not exploit code. They look for the injection pattern, not for
a working payload.

## 1. Splunk SPL — injection attempts on mainfunction.cgi

Fires on any request to `/cgi-bin/mainfunction.cgi` whose query carries the vulnerable
handlers (`apmupload`, `cvmupload`, `mac_addr`, `toswitch`) **and** shell-metacharacter /
command-substitution syntax.

```spl
index=web OR index=proxy OR sourcetype=*access*
  (uri="*/cgi-bin/mainfunction.cgi*" OR url="*mainfunction.cgi*")
  (uri_query="*apmupload*" OR uri_query="*cvmupload*" OR uri_query="*mac_addr*" OR uri_query="*toswitch*")
  (uri_query="*%24(*" OR uri_query="*%7C*" OR uri_query="*%3B*" OR uri_query="*%0A*"
   OR uri_query="*`*" OR uri_query="*&&*" OR uri_query="*||*")
| stats count min(_time) as first max(_time) as last by src_ip, uri, uri_query
| sort - count
```

## 2. Microsoft Sentinel / KQL

```kql
let vulnHandlers = dynamic(["apmupload","cvmupload","mac_addr","toswitch"]);
let metaChars   = dynamic(["%24%28","%7C","%3B","%0A","`","&&","||","$(","|",";"]);
W3SVC_Log
| where Url contains "/cgi-bin/mainfunction.cgi"
| where Url has_any (vulnHandlers)
| where Url has_any (metaChars)
| summarize Requests=count(), First=min(TimeGenerated), Last=max(TimeGenerated)
          by ClientIP, Url
| order by Requests desc
```

## 3. Plain grep / jq over raw access logs

If you have raw combined-log lines (Apache/Nginx style), grep for the CGI path and the
handlers, then eyeball the query string for metacharacters:

```sh
# Any mainfunction.cgi request touching a vulnerable handler:
grep -E "mainfunction\.cgi.*(apmupload|cvmupload|mac_addr|toswitch)" access.log

# Narrow to ones that ALSO carry shell/command-substitution syntax (raw or URL-encoded):
grep -E "mainfunction\.cgi.*(apmupload|cvmupload|mac_addr|toswitch)" access.log \
  | grep -E '(\$\(|`|%24%28|%7C|%3B|%0A|&&|\|\||[;&|])'
```

If your logs are JSON (one event per line), use jq to pull the fields:

```sh
jq -r 'select((.uri // .url // "") | test("mainfunction\\.cgi"))
      | select((.uri_query // .query // "") | test("apmupload|cvmupload|mac_addr|toswitch"))
      | [.time, .src_ip // .clientip, .uri, .uri_query] | @tsv' access.jsonl
```

## 4. Post-exploitation config audit (do this after any hit or after an upgrade)

The sibling injection cases (set_table / set_web_auth class) leave attacker-writable
config. After a suspected compromise, check the router config for:

- **Rogue admin accounts**: any local user with admin/web-admin privilege you did not create.
- **Unexpected static routes**: routes pointing at hosts you did not configure.
- **Changed web-auth / captive-portal settings**: auth method, realm, or redirect targets
  altered without a change ticket.
- **Firmware / config version**: confirm you are on 1.5.1.7 and the config backup predates
  the incident window.

Compare a known-good config backup against the current one and diff. Any admin user, route,
or auth setting that changed outside a maintenance window is a red flag.

## Notes / caveats

- The three CVE'd flaws are **authenticated** (CVSS PR:H). A hit means an admin session was
  used or attempted — correlate with admin-login logs to see which account.
- No IoCs (IPs, hashes, C2) are published for these CVEs, so hunting is behavioural, not
  indicator-based.
- These queries target the **pattern**, so they will also catch the non-CVE'd sibling
  injection cases in the same CGI. That is intentional (class-wide detection).