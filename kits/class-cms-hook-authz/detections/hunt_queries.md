# Hunt queries — CMS extension-point authorization class

Adapt field names to your SIEM. Goal: find the *behaviour* (anonymous callers reaching
state-changing extension points; mass deletion), not one CVE.

## 1. Anonymous POSTs to admin-ajax.php, by source and action
```
sourcetype=access_combined method=POST uri=*/admin-ajax.php*
| stats count values(action_param) as actions min(_time) as first max(_time) as last by clientip
| where NOT like(cookie, "%wordpress_logged_in%")
| sort -count
```
Follow-up: any `action=` value that deletes, exports, or toggles settings from an
anonymous client = review that handler.

## 2. REST v2 destructive calls from non-session clients
```
sourcetype=access_combined method IN (DELETE,POST) uri=/wp-json/wp/v2/*
| eval authed = if(match(cookie,"wordpress_logged_in"),"yes","no")
| stats count by clientip, uri, authed
| where authed="no" AND count > 5
```

## 3. Deletion storms (impact side, plugin-agnostic)
```
sourcetype=access_combined method=DELETE uri=/wp-json/wp/v2/* OR uri=*action=delete*
| bin _time span=5m
| stats dc(uri) as distinct_objects, count by clientip, _time
| where distinct_objects > 20
```

## 4. Nonce reuse across anonymous IPs (token harvesting / CSRF prep)
```
sourcetype=access_combined uri=*nonce=* OR uri=*_ajax_nonce=*
| stats dc(clientip) as ips values(uri) as uris by nonce_value
| where ips > 10
```

## 5. nopriv action enumeration
```
sourcetype=access_combined method=POST uri=*admin-ajax.php*
| rex "action=(?<action>[^&]+)"
| stats values(action) as actions by clientip
| where mvcount(actions) > 8   // one client probing many actions
```