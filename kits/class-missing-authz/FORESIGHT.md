# Class: Missing authorization in REST/config-management APIs (CWE-862/863)

## Pattern
Enterprise/data-flow/service frameworks expose REST endpoints that act on
references (assets, secrets, parameter providers, process groups, connectors,
config files) where the framework authorizes the *container* (e.g. a Connector)
but not the *referenced object* (e.g. Parameter Provider, Process Group, target file).
Same shape as Apache NiFi CVE-2026-68979 / -86089 / -81866 / -97733/-97734/-107163-5 /
-116607 / -116636, plus Apache Karaf CVE-2026-140880 (config file write escapes
reserved admin-role files) and Apache Airflow CVE-2026-120351 (asset-events API
discloses Dag runs the caller cannot read).

Variant pattern: authorization checked on the outer object, not the inner reference.

## Why more is coming
Authorization checks are added per-method, not per-reference-graph; as products
add new REST endpoints (AI-assisted config, connectors, parameter contexts), each
new endpoint is a fresh opportunity for the same mistake. CWE-862 is the recurring
flaw; CVEs accrue per-release (NiFi had ~10 in one cycle).

## Likely next products (variant analysis)
- Apache Airflow (asset-events API, similar auth gaps) — observed in feed.
- Apache Karaf / OSGi config admin (config service, file install) — observed.
- IBM/Red Hat/Spring/Camel/Kafka Connect and similar connector-based frameworks
  with config-as-data — same design, plausible.
- AI agent/MCP tool servers exposing config/flow APIs — new class of exposure.

## Early-warning signs
- New REST endpoints in release notes; new "migration", "connector", "parameter",
  "asset" API families.
- Fixes landing as authorization-only patches with no new API.
- oss-security/Apache mailing-list threads without CVE yet.

## What to do now
- Inventory all management REST APIs; for each, enumerate reference-like parameters
  and verify authorization on referent, not container.
- Require least-privilege + per-resource policies; never default-allow.
- Alert on writes to reference-referencing resources (config files, secrets, assets).
- Subscribe to oss-security and vendor security lists; watch release notes for
  silent auth fixes.
