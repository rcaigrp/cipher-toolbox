# Hunt queries — CodeIgniter4 upload bypass (CVE-2026-142155)

Splunk SPL (webserver/WAF logs):
  index=web (".php." OR ".phtml." OR ".phar." OR ".php;" OR ".php|") OR (filename=~"\\.$" AND (".jpg" OR ".jpeg" OR ".png" OR ".gif" OR ".webp"))
  | stats count by src_ip, filename, uri

Microsoft Sentinel KQL:
  WebTraffic
  | where url has_any (".php.", ".phtml.", ".phar.", ".php;", ".php|")
    or (url matches regex @"\\.(jpg|jpeg|png|gif|webp|bmp|svg|ico)\\.$")
  | summarize count() by client_ip, url

grep (plain log lines):
  grep -iE '(\.php|\.phtml|\.phar|\.inc|\.cgi|\.htaccess)|\.[[:space:]]*\.|\."$' access.log

jq (WAF JSON uploads):
  jq -r 'select(.filename | test("\\.(php|phtml|phar|inc|cgi|htaccess)([.\\s;|]|$)") or test("\\.$")) | .filename, .client_ip, .uri' waf.json

Post-incident: find uploads stored under PHP-executing dirs not matching image MIME
  # on the host (read-only)
  find <webroot>/uploads -type f ! -iname '*.jpg' ! -iname '*.jpeg' ! -iname '*.png' ! -iname '*.gif' ! -iname '*.webp' | xargs -n1 file
