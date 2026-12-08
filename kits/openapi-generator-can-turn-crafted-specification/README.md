# OpenAPI Generator code-injection kit (CVE-2026-120166 / GHSA-8h93-fq5g-cghx)

Threat: SAP Cloud SDK for JavaScript OpenAPI Generator (>=1.41.0 <4.9.2) interpolates
`operation.pathPattern` into generated JS unescaped -> arbitrary JS injection from a crafted spec.
CVSS 9.6 (CWE-94). Fixed in v4.9.2. No known exploit in the wild per NVD record (status Received).

Who is exposed: teams running codegen from untrusted/third-party OpenAPI specs, or CI jobs with
credentials in scope that process downloaded specs.

Files:
- detection/openapi-gen-codegen.yml (Sigma) - detect specs/codegen runs involving risky pathPattern content.
- detection/openapi-gen-generated.yar (YARA) - flag generated JS files containing unescaped injection patterns.
- detection/openapi-gen-network.rules (Suricata) - flag unexpected outbound calls from generated client code.
- hunt.md - hunt queries (grep/jq/Splunk/KQL).
- check_exposure.sh - read-only local exposure check (installed npm package versions, config files, listeners).
- mitigate.sh - dry-run by default; prints upgrade/hardening steps; --apply to apply (nothing destructive).
