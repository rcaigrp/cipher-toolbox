# Hunt queries — IP-normalization / differential-parsing class

Run these against your proxy (nginx/HAProxy/Squid), SSO/IdP logs, WAF, and
egress logs. They look for the *behaviour* of the class, not one CVE.

## 1. Proxy / WAF: non-canonical IP text in requests (nginx log_format with $uri / $request_uri)

```bash
# leading-zero octets, hex IPv4, trailing dots, URL-encoded space in IP, mapped IPv6, NAT64
zgrep -hE '(0[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|0x[0-9a-fA-F]{1,2}(\.0x[0-9a-fA-F]{1,2}){3}|[0-9]{1,3}(\.[0-9]{1,3}){3}\.{2,}|%20([0-9]{1,3}\.){3}[0-9]{1,3}|(?i)::[fF]{2,4}:|(?i)64:ff9b:)' \
  /var/log/nginx/access.log* | head -50
```

Splunk:
```
index=proxy (uri="*0*.*.*.*" OR uri="*0x*0x*0x*0x*" OR uri="*::ffff:*" OR uri="*64:ff9b:*" OR uri="*.%20*" OR uri="*..*")
| regex uri="(^|[?&=])0[0-9]{1,2}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}"
```

## 2. X-Forwarded-For anomalies (uppercase hex IPv6, mapped forms, multiple IPs)

```bash
zgrep -hiE 'x-forwarded-for.*(::[fF]{2,4}:|[0-9a-fA-F]*[A-F][0-9a-fA-F]*:)' /var/log/nginx/access.log* | head
```

## 3. SSO / IdP: dynamic client registration with fetchable URLs (Lemonldap-NG CVE-2026-129499 class)

Search OIDC provider logs for `registration` endpoints and inspect supplied
`redirect_uris`, `frontchannel_logout_uri`, `logo_uri`, `policy_uri` for
internal-range or non-canonical hosts:

```bash
grep -hE 'registration|redirect_uris|logout_uri' /var/log/lemmyldap* 2>/dev/null | \
  grep -oE 'https?://[^"]+' | grep -E '(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|::ffff:|localhost)' | sort -u
```

## 4. Egress: application servers connecting to link-local/metadata from user-supplied URLs (SSRF class tail)

```bash
# e.g. on the host or from netflow: connections to 169.254.169.254 or ::ffff:169.254.169.254
ss -tnp 2>/dev/null | grep -E '169\.254\.169\.254|::ffff:169\.254|fd00:|100\.64\.' 
```

## 5. Code inventory (run per repo)

```bash
grep -rnE 'Net::Netmask|Netmask->new|Netmask::new' --include='*.pm' --include='*.pl' . | head
grep -rnE '"ip-address"|ip-address@|"netmask"|ipaddr' package.json requirements*.txt setup.py 2>/dev/null | head
grep -rnE 'in (allowed|trusted|blocked)_?(hosts|ips|list)|contains?\((ip|addr)' --include='*.py' --include='*.js' --include='*.pl' . | head -30
```

## 6. Config: IP allow/deny lists in local config (check_exposure.py does this too)

```bash
grep -rnE '(allow|deny|whitelist|blacklist)[^=]*=.*([0-9]{1,3}\.){3}[0-9]{1,3}' /etc /opt 2>/dev/null | head -30
```

## 7. Perl ecosystem patch audit (this batch, oss-security 2026-12-23/24)

```bash
# installed versions vs fixed versions
perl -MNet::Netmask -e 'print $Net::Netmask::VERSION,"\n"' 2>/dev/null   # need >= 3.000
perl -MJSON::YY -e 'print $JSON::YY::VERSION,"\n"' 2>/dev/null           # need >= 0.07
perl -MURI::Template -e 'print $URI::Template::VERSION,"\n"' 2>/dev/null # need >= 0.25
perl -MHTTP::Promise -e 'print $HTTP::Promise::VERSION,"\n"' 2>/dev/null # need >= 0.8.0
```
