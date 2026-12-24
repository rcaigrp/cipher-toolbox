# Hunt queries — account-linking / verification class

Adapt table and field names to your stack. All are read-only.

## 1. Accounts whose email was verified only by the provider (no local verification record)

The CVE-2026-53516 primitive: local row linked to a provider identity where the LOCAL
`emailVerified` flag is false/absent but the link was allowed anyway.

```sql
-- auth DB (Postgres-ish; adapt)
SELECT u.id, u.email, u.email_verified, u.created_at,
       l.provider, l.created_at AS linked_at
FROM users u
JOIN identity_links l ON l.user_id = u.id
WHERE (u.email_verified IS FALSE OR u.email_verified IS NULL)
  AND l.created_at > NOW() - INTERVAL '30 days'
ORDER BY l.created_at DESC;
```

## 2. Pre-register-then-link correlation (signup IP vs OAuth login IP, same email)

Log-side (Splunk/Sigma-friendly):

```
event_type=signup earliest=-7d
| eval norm_email=lower(mobileify(email))
| join type=inner norm_email [ search event_type=oauth_login earliest=-7d
    | eval norm_email=lower(mobileify(email)) ]
| where signup.src_ip != oauth_login.src_ip
| stats min(signup.ts) as signup_ts, values(oauth_login.src_ip) as oauth_ips by norm_email
```

## 3. Verification-code attempt rate per account and per source

```sql
SELECT account_id, src_ip,
       count(*) FILTER (WHERE outcome='failure') AS fails,
       count(*) AS total,
       min(ts) AS first_seen, max(ts) AS last_seen
FROM verification_attempts
WHERE ts > NOW() - INTERVAL '24 hours'
GROUP BY 1,2
HAVING count(*) FILTER (WHERE outcome='failure') >= 5
ORDER BY fails DESC;
```

## 4. Gmail alias normalisation — same mailbox, many addresses

Catch alias-squatting against email-keyed merge logic (one mailbox = many valid addresses).

```sql
WITH norm AS (
  SELECT id, email,
         lower(split_part(email,'@',1)) AS local_raw,
         -- strip gmail dots and +tags; adapt per provider
         regexp_replace(lower(split_part(email,'@',1)), '[+.]', '', 'g') AS local_norm,
         split_part(email,'@',2) AS domain
  FROM users
)
SELECT domain, local_norm, count(*) AS n, array_agg(email ORDER BY created_at) AS addresses
FROM norm
WHERE domain IN ('gmail.com','googlemail.com')
GROUP BY 1,2
HAVING count(*) > 1;
```

## 5. Identity-link audit trail gaps (coverage check, not anomaly)

Every product in this class should emit an audit event on link/unlink. Find the ones that don't:

```
event_type=account_linked OR event_type=account_unlinked
| stats count by product, tenant
| where product NOT IN ("known-audited-list")
```
Any product with OAuth enabled but zero link events over 30 days either has no audit logging
(finding) or no linking feature (verify).

## 6. Cross-tenant identity collision (SaaS providers)

```sql
SELECT lower(u.email) AS email, count(DISTINCT u.tenant_id) AS tenants
FROM users u
WHERE u.email_verified = TRUE
GROUP BY 1
HAVING count(DISTINCT u.tenant_id) > 1;
```
Review each hit: legitimate (same person, two workspaces) vs auto-link confusion (stranger).
