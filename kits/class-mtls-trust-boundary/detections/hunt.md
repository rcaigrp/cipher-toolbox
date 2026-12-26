# Hunt queries — mTLS trust-boundary class

Run these against your log platform (Splunk / Elastic / Loki-Sigma / CloudWatch). They answer
the inventory and behaviour questions from FORESIGHT.md §5. Adjust index/field names.

## H1. Inventory: which hosts run a TLS library version in the affected class?
The wolfSSL bypasses affect 4.2.0–5.9.4 (A), 5.6.0–5.9.4 (B/C). The general question is
broader: any embedded/old TLS stack.

```spl
index=inventory sourcetype=package_scan
( package IN ("wolfssl","libwolfssl","wolfssl-dev") AND version < "5.9.6" )
OR ( package IN ("libssl3","openssl","libssl1.1") AND version IN ("1.0.2*","1.1.1*","3.0.0","3.0.1") )
| stats values(host) as hosts by package version
```
Elastic:
```
package.name:("wolfssl" or "libwolfssl") and package.version < "5.9.6"
```
Also ask vendors (email/portal): "which TLS library and version is embedded in <appliance>,
including any FIPS-validated module?" — product version is not enough.

## H2. Behaviour: mTLS-protected vhost serving requests with no/failed client cert
nginx (json error log or $ssl_client_verify in access log format):
```spl
index=nginx vhost_ssl_verify_client="on"
( ssl_client_verify="NONE" OR ssl_client_verify="FAILED" OR ssl_client_verify="REQUIRED" )
| stats count by src_ip, uri, ssl_client_verify
```
Envoy/Istio:
```spl
index=envoy downstream_tls_client_certificate_validated=false
| stats count by downstream_remote_address, requested_server_name
```
Splunk→ correlate: any src_ip with BOTH a failure burst and a later 2xx on the same vhost
within 5 minutes = the bug-(A) observable ("rejected, then let in on the next request"):
```spl
index=nginx vhost_ssl_verify_client="on"
| eval verdict=if(ssl_client_verify="SUCCESS","ok","fail")
| streamstats count eval=first_fail=if(verdict="fail",_time,null()) by src_ip
| where verdict="ok" AND isnot(first_fail) AND _time>first_fail AND _time<first_fail+300
```

## H3. Behaviour: client cert present in first handshake, absent on resumption
Needs a TLS-terminating device that logs session resumption (F5, Envoy `resumption` logs, or
Suricata `tls` events with `session_resumed`):
```spl
index=tls session_resumed=true dest_port IN (<mtls_ports>)
| transaction src_ip dest_ip
| where first_present_cert=true AND last_present_cert=false
```

## H4. Identity headers from outside the proxy net (Pomerium shape)
```spl
index=proxy OR index=app "X-SSL-Client-" OR "Ssl-Client-Verify" OR "X-Forwarded-Client-Cert"
NOT src_ip IN (<proxy_subnets>)
| table _time src_ip uri cs-header
```

## H5. FIPS-module exposure (high-impact subset)
```spl
index=inventory fips_mode=true
| append [ search index=inventory package="wolfssl*" | eval host=host ]
| stats values(version) by host
```
Cross-check: any host where fips_mode=true AND wolfssl version < 5.9.6 → the advisory's
bypasses reproduce through the FIPS Ready wrappers; treat as unmitigated.