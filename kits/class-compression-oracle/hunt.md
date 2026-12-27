# Compression-oracle (BREACH / CRIME) hunt queries
#
# The oracle needs two observable things: many requests whose attacker input
# varies, and response LENGTHS that the attacker can read. Hunt for both.
#
# Field names assume a common nginx `log_format` with $request_length /
# $body_bytes_sent and a JSON access log. Adjust to your schema.

## 1. Length clustering on secret-bearing routes (the oracle signature)
# A BREACH attacker varies one guess per request and watches body_bytes_sent.
# Real users do not produce dozens of responses whose sizes differ by a few
# bytes on the same route.
source=/var/log/nginx/access.log
| parse json
| where request_uri has_any ("/login", "/signin", "/password", "/reset", "/token", "/csrf", "/admin")
| summarize sizes = make_set(body_bytes_sent), n = count() by client_ip, request_uri, UserAgent
| where n > 60 and array_length(sizes) < 20
| project client_ip, request_uri, n, distinct_sizes = array_length(sizes)
| sort by n desc

## 2. Same route, monotonically varying input (per-byte probing)
# BREACH recovers one byte at a time: the attacker sends values that differ in
# a controlled way. Look for one client whose parameter values are all the same
# length but differ in a single character position.
| where request_uri has "/login" or request_uri has "/password"
| extend param = extract("q=([^& ]+)", 1, request_uri)
| where strlen(param) > 0
| summarize vals = make_list(param) by client_ip, bin(_time, 5m)
| where array_length(vals) > 30
| project client_ip, _time, n = array_length(vals), sample = vals[0]

## 3. Compression negotiated on a route that should not compress
# Any request to a secret-bearing route with Accept-Encoding including gzip is
# a candidate oracle input; volume is the signal.
| where request_uri has_any ("/login", "/reset", "/token", "/admin")
| where response_headers["Content-Encoding"] has "gzip"
| summarize n = count() by client_ip, request_uri
| where n > 100

## 4. Cross-check: is the secret stable?
# If the application's session/token logs are available, confirm the token value
# for one session does not change across requests. A stable value plus checks 1-3
# is the class confirmed on your own estate. (Read-only query on your app's
# session table/log; never log secret values in full.)
| where event_type == "session_issue"
| summarize distinct_tokens = dcount(session_fingerprint), n = count() by user_id
| where n > 5 and distinct_tokens < 3

## 5. Hunt for the composition in code (before any traffic)
# Run this in your repos; see check_exposure.py --path for the automated version.
rg -n --pcre2 \
   '(csrf|xsrf|authenticity|api[_-]?key|session[_-]?id)\s*[:=].*(render|template|response|hidden_field|csrf_token|csrf_field)' \
   --glob '*.{pl,pm,rb,py,php,js,ts,erb,tt,tmpl}'

rg -n 'gzip\s+on|mod_deflate|compress:|encode\s|GzipFilter|gzip_types' /etc/nginx /etc/apache2 2>/dev/null

## 6. What "clean" looks like
# - token regenerated (or masked with fresh randomness) per request
# - secret-bearing routes excluded from compression at the web tier
# - per-response random padding on the remaining secret-bearing responses
# - response Content-Length logged per route, so check 1 works at all