# Hunt queries — checkout-skimmer class (Magecart/formjacking)
# Each query is written to catch BEHAVIOUR (skimmer actions), not one IOC.
# Placeholder names in <angle brackets> are for you to fill with your stack.

## 1. Script inventory drift (primary early warning)
# Inventory every script URL your checkout pages load, hash it, and diff daily.
# A changed hash on a THIRD-PARTY (tag-manager/CDN/vendor) URL without a
# corresponding vendor release note is the class-defining signal.
#
#   # daily cron: fetch checkout page, list scripts, sha256 each
#   curl -s https://<shop>/checkout | grep -oE '<script[^>]+src="[^"]+"' \
#     | sed 's/.*src="//;s/".*//' | sort -u > /tmp/scripts-today.txt
#   # compare against yesterday's inventory + known-good hashes:
#   diff <(sha256sum-cached /tmp/scripts-today.txt) inventory/checkout-known-good.sha

## 2. CSP report-only violation spike
# If you ship CSP report-to, a burst of script-src / connect-src violations
# from checkout pages often precedes or accompanies a skimmer attempt
# (skimmer tries to load its host; policy blocks it; reports flood in).
#
#   index=csp_reports source_url=*checkout* | stats count by "csp-report"."blockedURI"
#   # alert when a blockedURI appears for the first time on a checkout page

## 3. Outbound to exfil-shaped destinations from web tier
#   index=network dest_port IN (80,443) AND (uri_path IN ("/collect","/upload",
#     "/exfil","/beacon","/hook") OR dest_host ENDSWITH ".tk" ".xyz" ".icu" ".top")
#   | stats count by dest_host, src_ip | where count > <threshold>

## 4. Form POST to unexpected hosts on payment pages
#   index=proxy OR index=zeek http_method=POST AND url=* AND referer=*checkout*
#   AND NOT dest_host IN (<allowlist: your PSP endpoints>)
#   | table _time, src_ip, dest_host, url, bytes_out | sort bytes_out DESC

## 5. Tag manager container audit
# GTM/GA containers are a known QuickFetch-class vector (Barnes & Noble).
#   - Enumerate every GTM container ID referenced by production pages.
#   - Alert when a container's published version changes outside a change window,
#     or when a container contains custom HTML with eval/atob/document.write.
#   - Query: index=web_assets | regex "<script[^>]*googletagmanager[^>]*>"
#     | stats values(container_id) by page_path

## 6. Payment-page JS change without deploy (negative-day signal)
#   - Any commit/asset change to payment-page templates or scripts outside the
#     release pipeline should page someone. In Magento/Shopify-class stacks,
#     watch for new files under skin/frontend, pub/static, layout/ directories:
#   find <magento_root>/pub/static -name "*.js" -mtime -1 -exec sha256sum {} + \
#     | diff - <published-manifest>.sha

## 7. DNS: fresh domains referenced by checkout pages
#   - Passive-DNS query for domains first-seen < 7 days that appear in your
#     checkout page HTML. Skimmers register throwaway exfil domains daily.