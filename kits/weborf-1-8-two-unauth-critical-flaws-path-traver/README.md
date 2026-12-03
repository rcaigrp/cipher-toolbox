# Weborf <1.8 — unauthenticated RCE kit

Threat: two unauthenticated critical flaws in Weborf < 1.8 (CVE-2026-142488 path traversal in WebDAV copy_move, CVE-2026-142489 CRLF injection in auth_check_request). Fixed in 1.8. Fixed exposure: upgrade or block PUT/COPY/MOVE + encoded CRLF/`../` at the edge.

**Who is exposed**: any host running weborf < 1.8, especially default deployments started by hand (uid=0) or with WebDAV/auth-provider exposure.

Files:
- check_exposure.sh — read-only local check: installed weborf version, risky config, exposed services. Prints a verdict.
- mitigate.py — dry-run by default; with --apply performs hardening/workaround steps (service changes, proxy rules).
- detection/weborf_crlf_traversal.yml — Sigma rules for access/proxy logs.
- detection/weborf_webdav.yar — YARA rules for local files/memory artifacts.
- detection/weborf_webdav.rules — Suricata rules for network.
- hunt.md — Splunk SPL, KQL, grep/jq hunt queries.
