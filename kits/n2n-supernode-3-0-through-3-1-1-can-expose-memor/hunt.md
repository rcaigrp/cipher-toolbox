# Hunt Queries for n2n Supernode Vulnerability

## Splunk SPL

```
index=network_logs udp_port=10000
| stats count by src_ip, dst_ip, dest_port
| where count > 100
```

## Microsoft KQL

```
// Hunt for unusual UDP traffic to supernode port
NetworkEvents
| where RemotePort == 10000 and Protocol == "UDP"
| summarize count() by RemoteIp, LocalIp
| where count_ > 100
```

## Grep/JQ

```bash
# Check system logs for n2n processes
grep -r "n2n_supernode" /var/log/ 2>/dev/null

# Check for UDP listening on port 10000
ss -uln | grep 10000
```