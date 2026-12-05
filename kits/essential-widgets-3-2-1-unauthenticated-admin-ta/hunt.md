# Hunt queries — Essential Widgets CVE-2026-142685

## Splunk SPL (web logs)
index=web sourcetype=access_combined (uri_query=*topic_count_scale_callback* OR uri=*topic_count_scale_callback*)
| stats count by src_ip, uri_query, user_agent

## Microsoft Sentinel / KQL (HTTP logs)
CloudAppEvents
| where Url contains "topic_count_scale_callback"
| summarize count() by IP, Url, UserAgent

## Plain grep / jq over access logs
grep -i 'topic_count_scale_callback' access.log | head -50
jq -r 'select(.uri|test("topic_count_scale_callback";"i")) | [.remote_addr,.uri] | @tsv' access.jsonl 2>/dev/null

## Filesystem hunt (plugin source on a local install)
grep -RIn "topic_count_scale_callback" --include=*.php .
File path check: includes/ew-block/blocks/ew-tags/index.php (ew_tags_render_shortcode)

## Account-takeover review (WordPress)
- Query wp_users / admin roles for recent creation or role change (e.g. last 7 days)
- Review wp_usermeta for fresh login_token / auth cookies; compare with shortcode-hit timestamps
