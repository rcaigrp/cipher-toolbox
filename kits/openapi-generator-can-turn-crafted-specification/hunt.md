# Hunt queries — SAP Cloud SDK JS OpenAPI Generator injection

## grep (local files)
grep -rInE "pathPattern" --include='*.js' --include='*.ts' --include='*.json' --include='*.yaml' --include='*.yml' . | grep -v node_modules

## jq (scan OpenAPI specs for suspicious pathPattern values)
jq -r '.paths // {} | to_entries[] | .key as $p | .value | to_entries[]? | .value | to_entries[]? | select(.value.operationId != null) | "\($p) \(.key) \(.value.pathPattern // .value.path)"' spec.json 2>/dev/null
# simpler: list pathPatterns containing quotes, backticks, ${, or JS metachars
jq -r '.paths[]? | to_entries[]? | .value.pathPattern' spec.yaml 2>/dev/null | grep -E '["'"'"'`$\\]|\$\{|eval|Function|process\.env|require\('

## Splunk SPL
index=npm OR sourcetype=npm* | search CommandLine=*openapi-generator* OR name=*cloud-sdk-js* | stats count by host, user, CommandLine

## Microsoft KQL
DeviceProcessEvents
| where FileName in~ ("npm","npx","node")
| where ProcessCommandLine has_any ("openapi-generator","cloud-sdk-js")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
