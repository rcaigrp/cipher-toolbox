# Hunt queries - @convex-dev/auth verification-code account takeover
# (GHSA-hmvv-g278-4x95 and the 0.0.97-0.0.99 follow-ups: GHSA-jrf4-9rqv-jq54,
# GHSA-8294-qrgq-r2pw, GHSA-v5f6-vr9p-5pr6, GHSA-2rvq-qw9x-f762)
#
# Source material for these queries is Convex function-call logs only.
# The board's "patch to 0.0.98+" line is STALE: 0.0.98 was an incomplete fix.
# Correct floor for v1 users is 0.0.100+ (never 0.0.97 - broken TS build).
#
# Field names below are generic placeholders (message, target_account, src_ip,
# ts). Map them to whatever your log shipper actually ingests. Nothing here has
# been verified against real Convex log output - treat field names as TODO.

---

## 1. Splunk SPL

### 1.1 Verify-endpoint bursts, then new sessions on the same accounts (primary hunt)

```spl
index=convex_auth ( sourcetype=convex_logs )
("Invalid verification code" OR verificationCode OR verifyCode OR "code is invalid")
OR "created session" OR "session created" OR "identity created"
| eval event_class = case(
    like(message, "%Invalid verification code%") OR like(message, "%verificationCode%"), "code_event",
    1=1, "session_event")
| stats min(ts) as first_seen, max(ts) as last_seen, count as events
    values(message) as msgs by target_account
| where events > 10
| sort - events
```

Interpretation: any `target_account` with a dense burst of code events followed by
session events in the same window is a takeover candidate. Pull the full event
list per account (`| where target_account="<acct>"`) and check whether a session
was issued WITHOUT a matching legitimately-redeemed code. Prioritise admin /
privileged accounts and accounts created in the 0.0.25-era window.

### 1.2 The fix's own rejection line (patched deployments only)

```spl
index=convex_auth "Low-entropy verification code used for provider"
| stats count by provider, src_ip, target_account
```

Every hit = someone hitting the rejected redemption path. Not an incident on
0.0.100+ by itself, but it means active probing: widen 1.1 to that source.

### 1.3 Password sign-in burst against a locked/rate-limited account (GHSA-8294 path)

```spl
index=convex_auth ("Invalid password" OR "sign in failed" OR "Incorrect password")
OR "rate limit" OR "too many attempts" OR locked
| bin _time span=10m
| stats count as failures, dc(src_ip) as distinct_srcs by target_account, _time
| where failures > 10
| sort - failures
```

On < 0.0.99 the sign-in rate limit could be bypassed with unlimited guesses even
on locked accounts, so a large failure count with NO lockout effect is expected,
not a bug in your logging.

### 1.4 Sessions issued with no matching code redemption (post-hoc audit)

```spl
index=convex_auth ("created session" OR "session created" OR "identity created")
| eval had_code = if(match(message, "(?i)verification|otp|code"), "yes", "unknown")
| stats values(message) by target_account, _time
| where had_code="unknown"
```

Rough, but on the pre-0.0.100 versions the redemption check looked a code up by
hash only - any session that cannot be tied to a specific verified code request
for that identity deserves manual review.

---

## 2. Microsoft KQL

### 2.1 Code-failure burst then session on same account

```kql
ConvexAuthLogs
| where TimeGenerated between (datetime(2026-09-01) .. now())
| where Message has_any ("Invalid verification code", "verificationCode",
                         "verifyCode", "code is invalid",
                         "created session", "session created", "identity created")
| extend EventClass = case(
    Message has_any "Invalid verification code", "code_event",
    Message has_any "created session", "session_event",
    Message has_any "session created", "session_event",
    Message has_any "identity created", "session_event",
    "other")
| summarize Events = count(), First = min(TimeGenerated), Last = max(TimeGenerated),
            Sample = tostring(pack_array(Message, 5)) by TargetAccount
| where Events > 10
| sort by Events desc
```

### 2.2 Low-entropy rejection line (patched deployments)

```kql
ConvexAuthLogs
| where Message has "Low-entropy verification code used for provider"
| summarize Count = count() by Provider = tostring(Extract(@"provider ""([^""]+)""", 1, Message)), SrcIP, bin(TimeGenerated, 1h)
| sort by Count desc
```

### 2.3 Password brute force on locked accounts

```kql
ConvexAuthLogs
| where Message has_any ("Invalid password", "Incorrect password", "sign in failed")
   or Message has_any ("rate limit", "too many attempts", "locked")
| summarize Failures = count(), Srcs = dcount(SrcIP) by TargetAccount, bin(TimeGenerated, 10m)
| where Failures > 10
| sort by Failures desc
```

---

## 3. Plain grep / jq (raw log files, e.g. `npx convex logs` output piped to a file)

### 3.1 Count code-verification failures per account-ish token

```bash
# Adjust the account regex to your log format.
grep -Ei "invalid verification code|verificationCode|verifyCode|code is invalid" convex.log \
  | grep -oE "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+|\+[0-9]{7,15}" \
  | sort | uniq -c | sort -rn | head -50
```

### 3.2 Low-entropy rejection line (patched library probe detector)

```bash
grep -F "Low-entropy verification code used for provider" convex.log
```

### 3.3 Burst detection: >20 code failures per account per 5-minute window

```bash
grep -Ei "invalid verification code|code is invalid" convex.log \
  | awk '{ match($0, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+|\+[0-9]{7,15}/);
           acct = substr($0, RSTART, RLENGTH);
           # $1 assumed to be an ISO timestamp; adjust to your format
           win = substr($1, 1, 15) "0";   # crude 10-minute bucket; tune me
           print win, acct }' \
  | sort | uniq -c | awk '$1 > 20 { print }' | sort -rn | head
```

### 3.4 jq over JSON-structured logs (if your shipper emits one JSON object per line)

```bash
# fields assumed: .ts .message .account .ip - rename to your schema
jq -r 'select(.message | test("verification code|verificationCode|verifyCode"; "i"))
       | [.ts, .account, .ip] | @tsv' convex.jsonl \
  | cut -f2 | sort | uniq -c | sort -rn | head -50

# Sessions after failures for the same account, within 30 minutes:
jq -r 'select(.message | test("created session|session created|identity created"; "i"))
       | .account' convex.jsonl | sort -u > /tmp/sessions.txt
jq -r 'select(.message | test("invalid verification code"; "i"))
       | .account' convex.jsonl | sort -u > /tmp/failed.txt
comm -12 /tmp/sessions.txt /tmp/failed.txt   # accounts in BOTH lists = triage first
```

---

## 4. What a hit means / triage order

1. `target_account` in both 1.1 output and your admin/privileged list -> assume
   compromised until proven otherwise: force session invalidation, rotate any
   secrets the session could reach, review actions taken in the window.
2. Any hit in 1.2 on a 0.0.100+ deployment -> active probing; check whether the
   same src_ip also appears in 1.1/1.3.
3. Hits in 1.3 against accounts that ARE rate-limit locked in your user table ->
   GHSA-8294 path being exercised.
4. Everything above, re-run across the full exposure window: from whenever the
   deployment first used 0.0.25-0.0.96 (or 0.0.97-0.0.99 for the follow-ups)
   through your patch date.

## 5. Known-unknowns (do not present these as facts to your team)

- Exact field names in real Convex logs: NOT verified; all queries above are
  written against generic placeholders.
- Whether `auth:signIn` / "Invalid verification code" strings match actual log
  output: cited by an aggregator article, unconfirmed against vendor docs.
- The CVSS scores and full text of the 0.0.99/0.0.100-series advisories beyond
  the titles quoted in the investigation notes.
