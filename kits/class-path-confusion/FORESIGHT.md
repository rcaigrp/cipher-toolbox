# Class: Path / identity confusion between container and application

## Pattern
Application framework derives the action/resource it exposes from the raw request path (or another attribute) instead of the path the servlet container / proxy has decoded and normalized. The authorization decision (container security constraint, URL-pattern filter, proxy rule) and the application's dispatch then disagree: a request authorized as one resource is executed as another.

## Evidence (from this feed, 2026-11-30)
- CVE-2026-133642: Apache Struts — action mapped from a path that differs from the one the servlet container authorized (pre-release record; affected versions to be published).
- CVE-2026-133636: Fetch Metadata Interceptor accepts cross-site requests its resource isolation policy rejects.
- CVE-2026-133649 / 133644: HTTP method restriction declared on an action is not enforced (declarative intent vs. runtime behaviour disagree).
- CVE-2026-133641/133640: disproportionate expansion / BigDecimal handling in tag rendering — resource-consumption rather than path confusion but same theme: application mis-handles attacker-controlled values where the container sees another.
- Related historical class: path normalization issues in web frameworks/containers (e.g. Tomcat, Jetty, IIS-style URL decoding), front-end/proxy vs app mismatch.

## Why more of it is coming
- Frameworks keep growing declarative config (routing, method restriction, URL constraints) that the framework doesn't fully enforce at dispatch time.
- Zero-day mindset: every framework that does URL/resource dispatch after a WAF/proxy adds a second parser. Each parser pair is a potential disagreement.

## Which products likely share the design (high confidence)
- Any JVM framework with container-declared security constraints + own action dispatch (Struts, Spring MVC/Security, JSF, WebObjects, older WebLogic servlet-style apps).
- Reverse-proxy-fronted apps where the proxy applies URL rules but the app re-parses the raw path (Tomcat/Jetty/Undertow behind nginx/HAProxy/ALB).
- Confidence: HIGH that other framework/proxy combos will fall to this; MEDIUM which specific ones get patched/CVE'd.

## Early-warning signs
- Release notes mentioning "normalize", "decode", "resolve", "bypass", "constraint" changes.
- CVE feeds with titles "does not enforce", "differs from", "not applied to", "isolation policy".
- Security constraints declared in app config + URL-pattern filtering at the edge: mismatch is the vuln.

## What to do NOW
- Inventory every app + its front-end: where is authz enforced (container, proxy, app)? Don't rely solely on the proxy.
- Lint configs: ensure the app dispatches on the container's normalized path, not raw request line.
- Add canary requests logging raw path vs normalized path.
- Monitor 5xx + 403 bursts; treat a request authorized at the edge but executed as different action as high severity.
- Enable verbose access-log fields: original URI, decoded URI, resolved action.
