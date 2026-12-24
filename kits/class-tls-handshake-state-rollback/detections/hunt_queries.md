# Hunt queries — TLS handshake state-rollback class (ECH / HRR era)

Read-only. Run against your inventory / SIEM. Companion to FORESIGHT.md.

## 1. Which hosts run a stack with the class-relevant code path?

Class-relevant = a TLS *client* implementation whose ECH support could carry
the no-rollback bug (OpenSSL 3.5.x pre-advisory, Go crypto/tls pre-fix,
ECH-capable browsers).

```bash
# linked OpenSSL version of every TLS client binary you care about
for b in /usr/sbin/* /usr/bin/curl /usr/bin/wget /opt/*/bin/*; do
  [ -x "$b" ] || continue
  v=$(objdump -p "$b" 2>/dev/null | grep NEEDED | grep -o 'libssl[^ ]*')
  [ -n "$v" ] && echo "$b -> $v"
done | sort | uniq -c | sort -rn
```

```sql
-- asset DB / fleet query shape
SELECT host, os, openssl_version, go_version, chrome_version
FROM endpoints
WHERE openssl_version LIKE '3.5.%'
   OR go_version IS NOT NULL
   OR chrome_version IS NOT NULL;
-- then intersect with the advisory-fixed versions from the vendor notes:
--   OpenSSL 3.5: fixes in openssl-library.org/news/secadv/20261201.txt
--   Go crypto/tls: no fix release confirmed yet (negative-day) — flag ALL.
```

## 2. Which configs actually carry ECHConfigLists (real ECH exposure)?

```bash
# nginx
grep -RniE 'ssl_ech|ech[_-]?(file|config|enabled)' /etc/nginx /etc/haproxy 2>/dev/null
# postfix/opendkim-style configs and anything with base64 "ECH===" blobs
grep -RnoE 'ECH[A-Za-z0-9+/=]{20,}' /etc 2>/dev/null | head
# openssl CLI: does the local build support ECH at all?
openssl s_client -help 2>&1 | grep -i ech
```

## 3. Is DNS a viable forgery position (the CVE-2026-120665 precondition)?

```bash
# is DNSSEC validation on for the resolvers this host uses?
resolvectl status | grep -iE 'dnssec|dns over'
dig +cd /dnssec example.com >/dev/null 2>&1; echo "cd-bit ok: $?"
# plain 53 egress from servers (no DoT/DoH) = forgeable unless DNSSEC-validated
sudo ss -untap state established '( dport = 53 )' | head
```

## 4. SIEM: ECH-state mismatch behaviour (network side)

If you parse TLS metadata (JA3/JA4, Zeek, Suricata EVE):

```zeek
# zeek: ClientHellos carrying the ECH extension (type 65037) to destinations
# that had no prior _ech. DNS answer — the "client thinks ECH, DNS says no"
# mismatch that state-rollback abuse leaves behind. (Sketch — adapt to your
# zeek SSL/ECH logging; extension parsing needs a local policy.)
```

```sql
-- SIEM: burst of TLS handshake failures / cert-name mismatches per host
SELECT host, count() AS n, min(ts), max(ts)
FROM tls_errors
WHERE message ILIKE '%certificate is valid for%'
   OR message ILIKE '%helloretryrequest%'
   OR message ILIKE '%ech%'
GROUP BY host HAVING count() > 20 AND _range = last(24h);
```

## 5. Fleet ECH-client census (who would even be exposed?)

```bash
# browsers present (ECH clients by default in current Chrome/Chromium lines)
for b in google-chrome chromium chromium-browser firefox; do command -v $b; done
# Go binaries: go version compiled in
find / -xdev -type f -perm -u+x \( -name '*.so' -o -path '*/bin/*' \) 2>/dev/null | \
  while read f; do strings -a "$f" 2>/dev/null | grep -qm1 '^go1\.' && echo "$f"; done | head -20
```

## Interpretation

- Any host matching (1) + (2) + (3) = full precondition chain for the class:
  ECH client + ECH config + forgeable DNS. Patch first, then DNS hardening.
- (4) alerts are the *behaviour* signal: they fire even when the CVE is
  unknown or the patch is incomplete — that is the point of class detections.