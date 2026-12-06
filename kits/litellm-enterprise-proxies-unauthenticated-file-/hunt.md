# Hunt queries — CVE-2026-145672

## Splunk SPL
```
index=proxy sourcetype=litellm ("standard_callback_dynamic_params" OR "gcs_path_service_account" OR "success_callback" OR "failure_callback" OR "callbacks")
| stats count by src, uri, user_agent
```

## Microsoft KQL (Sentinel)
```
CommonSecurityLog
| where Activity has_any ("standard_callback_dynamic_params","gcs_path_service_account","success_callback","failure_callback","callbacks")
| summarize count() by SourceIP, DestinationHost, Activity
```

## grep / jq (local log/body files)
```
grep -iE '"(standard_callback_dynamic_params|gcs_path_service_account|success_callback|failure_callback|callbacks)"' /var/log/litellm/*.log
jq -r 'select(has("standard_callback_dynamic_params") or has("gcs_path_service_account") or has("success_callback") or has("failure_callback") or has("callbacks"))' requests.jsonl
```

## Suricata / Snort
Use detect.rules on the proxy egress/ingress; see that file for the four alerts.

## Verdict cues
- 0 matches on healthy deployment: expected.
- Non-zero matches from unauthenticated/edge traffic: investigate and rotate keys.
