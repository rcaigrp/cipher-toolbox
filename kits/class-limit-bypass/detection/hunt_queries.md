# Hunt queries — resource-limit-bypass class (document/parse/upload exhaustion)
# Adapt to your SIEM. These hunt the behavior, not one CVE.

## 1. Worker OOM/kill events after ingestion traffic (Splunk / generic)
index=linux OR index=os "Out of memory: Killed process" (tika OR tesseract OR convert OR ingest OR parse)
| stats count by host, process, _time
| where count > 3

## 2. Upload endpoint receiving bodies with no Content-Length or chunked encoding,
##    then the app log shows a size-limit error OR a timeout right after (the bypass shape)
index=web sourcetype=access_combined method=POST (uri=*upload* OR uri=*import* OR uri=*ingest* OR uri=*parse*)
| eval declared=if(isnotnull(request_body_size), request_body_size, 0)
| eval undeclared_large = (isnull(bytes_out)=1 AND bytes_in > 5000000)
| search undeclared_large=1
| stats sum(bytes_in) as total, count by src_ip

## 3. tmp / upload volume growth vs baseline (filesystem metric)
host_metrics.filesystem.used_pct{mount=/var/tmp OR mount=/var/lib/app/uploads}
| delta delta(eval=used_pct) as growth
| where growth > 20   # 20 points in one interval = bomb-fill candidate

## 4. Parser processes crash-looping (depth/ratio limits or bad input)
index=process OR index=sysmon Image IN ("*tika*", "*tesseract*", "*ffmpeg*", "*convert*") EventCode=1 OR ExitCode!=0
| bin _time span=10m | stats dc(Image) as parsers, count as crashes by _time
| where crashes > 10

## 5. Container memory-limit kills (if parsers run containerized)
"killed" AND "OOMKilled" AND (docker OR containerd OR kubernetes)
| stats count by container, pod | where count > 2
