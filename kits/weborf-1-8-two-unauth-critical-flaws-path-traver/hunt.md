# Hunt queries

Splunk SPL:
- `index=web access_log | search uri="*%0D%0A*" OR uri="*%0d%0a*" | stats count by client, uri`
- `index=web access_log | search (method=PUT OR method=COPY OR method=MOVE) AND (uri="*../*" OR dest="*../*") | stats count by client, uri`

Microsoft KQL (Sentinel):
- `W3CIISLog | where csUri has "%0D%0A" or csUri has "%0d%0a"`
- `W3CIISLog | where csMethod in ("PUT","COPY","MOVE") and (csUri has "../" or csUri has "..\\")`

grep/jq:
- `grep -iE '%0d%0a|%0d|%0a' access.log`
- `jq -r 'select(.method=="COPY" or .method=="MOVE" or .method=="PUT") | .dest // .destination' access.json | grep '\.\./'`
