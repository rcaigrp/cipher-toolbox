# Hunt queries

## Splunk SPL
```
index=web (uri="*/goform/formWlbasic*" OR url="*/goform/formWlbasic*")
  AND method=POST
  AND (uri="*repeaterSSID=*" OR query="*repeaterSSID=*")
| stats count by src_ip, uri, clientip
```

## Microsoft KQL
```
W3CIISLog
| where csUriStem has "/goform/formWlbasic"
  and csMethod == "POST"
  and csQueryString has "repeaterSSID="
| summarize count() by csUserHost, csUriStem
```

## grep / jq (access logs)
```
grep -E '/goform/formWlbasic.*repeaterSSID=' nginx.access.log | grep -E '[;&|`$()<>]'
jq -r 'select(.uri|test("/goform/formWlbasic")) | select(.method=="POST") | select(.query|test("repeaterSSID=[^;&|`$()]*") | not)' access.log.json
```

Look for shell metacharacters anywhere near repeaterSSID in query or body.
