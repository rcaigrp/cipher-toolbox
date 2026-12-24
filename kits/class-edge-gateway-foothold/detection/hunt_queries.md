# Hunt queries — edge-gateway foothold class

Behaviour to hunt: rogue admin accounts, admin role changes, config export, admin cert
enrollment, and auth-bypass-shaped request bursts on internet-facing VPN/firewall/WAF
gateways. Adapt field names (`@timestamp`, `src_ip`, `user`, ...) to your SIEM.

## 1. New admin account on any gateway (Splunk)

```
index=network source IN ("fortigate","fortiweb","asa","fts","panos","ics","bigip")
(eventtype=admin* AND (action=create OR action=add OR action=new))
OR tags IN ("admin_account_created")
| stats min(_time) AS first, max(_time) AS last, values(user) AS actor,
        values(dest) AS gateway BY account_name
| where NOT match(actor, "(?i)(service-account|scim|terraform|automation)")
```

Triage: does the account exist in the IdP? If not → treat as rogue until proven otherwise;
capture the actor's source IP and the session that created it.

## 2. 401-burst then 200 on admin paths (Splunk / generic web logs)

```
index=proxy OR index=waf dest_category IN ("vpn","firewall","gateway_mgmt")
| transaction clientip maxspan=10m
| where mvcount(eval('like(status,"401") OR like(status,"404")')) > 20
  AND searchmatch('like(uri,"*admin*") OR like(uri,"*ui/login*")')
  AND like(status,"200")
| stats count BY clientip, uri, useragent
```

## 3. Encoded traversal fragments toward gateway paths (KQL)

```
HttpRequest has_any ("url","cs-uri") and
  (Request-Url has_any ("%2e%2e","%252e","..%2f","%2f..")) and
  (Request-Url has_any ("/admin","/ui/","/remote/","/ssl-vpn","/+CSCOE+"))
| summarize hits=count(), ips=dynamic(["SourceIp"]), agents=make_set(UserAgent)
  by bin(Timestamp, 5m)
```

## 4. Config export / backup events (EQL, Elastic)

```
any where event.type == "change" and
        (event.action : ("config_export","config_download","backup_create") or
         (event.category == "user-management" and user_target.role : ("admin","super-user")))
```

## 5. New admin certificate / SSH key on a gateway (any SIEM)

```
(event.action IN ("cert_enroll","cert_import","ssh_key_add","apikey_create"))
AND (object.scope IN ("admin","local-user","system"))
AND NOT (change_ticket exists)
```

## 6. Management-plane session from the internet (asset inventory join)

```
index=gateway_logs interface=management status=200
| iplocation src_ip
| lookup gateway_inventory.csv hostname OUTPUT expected_admin_source
| where NOT cidrmatch(expected_admin_source, src_ip)
| stats values(user), values(uri), min(_time), max(_time) BY src_ip, hostname
```

## Escalation rule of thumb

Any hit on 1, 2 or 4 on an internet-facing gateway: assume the gateway is compromised
until the config, admin list and certificates are verified against a known-good backup and
the device is rebuilt (an upgrade alone does not remove data-plane persistence).