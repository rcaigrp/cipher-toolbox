title: Identity/Token Boundary — Same Parsed Key, Different Principals
id: 7c1e2f40-token-boundary-0002
status: experimental
description: >
  Hunt query (Splunk-style pseudo-SPL; adapt to your SIEM): flag cases where
  the same parsed session/scope/tenant key value is used by more than one
  distinct principal tuple (user_id, tenant_id, api_key_id) within a window.
  That is the observable signature of delimiter-join identity confusion:
  two different inputs collapse to one parsed key (cf. mem0 CVE-2026-116575
  session_scope collision; Apache CXF OAuth2 token serialization identity
  confusion advisory).
author: cipher (defensive)
date: 2026-12-12
search: |
  index=app_logs (field=session_scope OR field=tenant_key OR field=principal_key)
  | stats dc(user_id) as distinct_users dc(tenant_id) as distinct_tenants
        values(user_id) as users values(tenant_id) as tenants
        by session_scope
  | where distinct_users > 1 OR distinct_tenants > 1
  | eval suspicious_users=mvcount(users)
  | table session_scope, distinct_users, distinct_tenants, users, tenants
falsepositives:
  - Shared service accounts; exclude known service principals.
level: high
