# Hunt Queries

## grep (manifests)
grep -r "version.*\.\./" .
grep -r "version.*\\\\" .

## jq (package.json)
jq '.version | select(contains("../") or contains("..\\"))' package.json

## Splunk SPL
index=pnpm_logs "version" "../" OR "version" "..\\"

## Microsoft KQL
SecurityEvent
| where EventData has "version" and (EventData has "../" or EventData has "..\\")