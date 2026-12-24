# Hunt queries — device code flow class

The identity layer is where this class is caught. Everything below is read-only.

## Entra ID / Microsoft Graph

```kql
// Any device code sign-in at all (baseline, 30d)
SigninLogs
| where TimeGenerated > ago(30d)
| where Protocol == "DeviceCode"
| summarize SignIns = count(), Users = dcount(UserPrincipalName) by bin(TimeGenerated, 1d), AppDisplayName
```

```kql
// Device code sign-in from outside corporate ranges
SigninLogs
| where TimeGenerated > ago(30d) and Protocol == "DeviceCode"
| where not (IPAddress startswith "203.0.113." or IPAddress startswith "198.51.100.")  // <-- your ranges
| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, ResultType
```

```kql
// Device code sign-in followed by mail rule creation within an hour (classic exfil)
let dcf = SigninLogs | where TimeGenerated > ago(7d) and Protocol == "DeviceCode" and ResultType == 0
          | project UPN = UserPrincipalName, T = TimeGenerated;
AuditLogs
| where TimeGenerated > ago(7d) and OperationName == "New rule created"
| join kind=inner (dcf) on $left.AccountUpn == $right.UPN
| where TimeGenerated between (T .. T + 1h)
| project TimeGenerated, AccountUpn, OperationName, TargetResources
```

## Okta

Okta system log exposes the grant/authenticator used per authentication. Hunt
for authenticator context values associated with device flows and for
`system.log.authentication.success` events where the user is not on a
corporate network and the factor is a push or OTP immediately followed by a
new session from a different IP. (Okta field names vary by log streaming
config; verify against your own event samples before alerting.)

## Keycloak

Keycloak events are admin/event-store based. Look for:

- `CODE_TO_TOKEN` events (the device grant's token exchange step) — a spike or
  events from unexpected clients is the signal.
- `DEVICE_VERIFICATION` / device verification events if your version emits them.
- Any `CODE_TO_TOKEN` where the client is not on your allow-list.

## Generic IdP-agnostic hunt

If your IdP does not expose a protocol field, hunt the behaviour instead:

1. A sign-in where the **authenticating device/IP differs from the IP that
   started the authorization request** (requires the IdP to log both halves).
2. A sign-in from a **datacenter/VPN/anonymous IP** for a user whose history
   is corporate-only.
3. A **new app consent** or **new mailbox rule** within 60 minutes of any
   interactive sign-in by the same user.

## Triage notes

When you get a hit:

1. Was the device code sign-in from an allow-listed client? If yes, confirm
   the change/ticket, then close.
2. If no: revoke sessions and refresh tokens, reset the password, review MFA
   methods and app role assignments. Remember access tokens can stay valid up
   to ~1 hour after revocation depending on platform.
3. Check for mailbox rules, app consent grants, service principal creation,
   and federated credential additions in the following hours.
4. Preserve the sign-in log entry — the `CorrelationId` links the device half
   to the user half.
