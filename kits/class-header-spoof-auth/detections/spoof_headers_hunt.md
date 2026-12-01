# Hunt / detection ideas

Sigma (rough, illustrative):
```yaml
title: Client-supplied forwarding header disagrees with request target
logsource:
  product: webserver
detection:
  selection:
    - Host|endswith:
        - '.internal'
  condition: selection
  filter_proxy:
    header: X-Forwarded-Host AND X-Forwarded-Host != Host
  (pseudo) : requests where Host/X-Forwarded-Uri differ materially from the upstream target
```

Suricata/Snort-style pseudo-rule:
  alert http any any -> any any (msg:"Potential header-spoof auth bypass attempt"; http.host; content:"X-Forwarded-Uri"; http_header; nocase;)

Hunt queries (web access logs):
- SELECT src, host, x_forwarded_uri FROM access_log WHERE x_forwarded_uri IS NOT NULL AND x_forwarded_uri != host AND request_path NOT LIKE '/health%' ;
- alert on requests where Authorization present but session/host mismatch in gateway logs.
