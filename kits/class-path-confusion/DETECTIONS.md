# Class-wide detection notes

Hunt queries / config review:
- Log review: raw_path != decoded_path != resolved_action — high severity.
- Grep app source for dispatch-by-raw-path: getRequestURI/getServletPath/getPathInfo/request.pathInfo.
- Review every web.xml / URL pattern + container security-constraint declaration; confirm it is enforced at dispatch, not just at proxy.
- Review proxies (nginx/HAProxy/ALB/CDN) for URL rules that differ from app route table.
