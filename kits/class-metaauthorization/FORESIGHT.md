# Foresight: Authorization/validation bugs in metadata & catalog services

## Pattern
Several distinct Apache Polaris flaws (CVE-2026-129921/963/974/015/017/019) in one release train:
list-based sibling checks that skip same-named siblings, improper validation in location overlap, file paths in cleanup ops, and metadata verification. Class: authorization decisions based on incomplete or wrong set of sibling/location context.

## Why more is coming
Same failure mode repeats across catalogs/metadata services (Apache Polaris, Unity Catalog, Hive Metastore, Glue, Snowflake Horizon, etc.). Default sibling-comparison logic, path join/clean logic, and metadata trust boundaries are error-prone.

## Likely next (variant analysis)
- Same-class checks in other catalog/schema services (Iceberg/Delta/Hudi metadata layers, Dremio, Nessie, Tabular).
- Storage-location path validation (S3/Azure/GCS prefix overlap) across object-store integrations.
- Cleanup/retention paths in metadata services (path traversal in admin ops).
Confidence: medium — not directly confirmed, but the same defaults apply.

## Early-warning signs
- Multiple CVEs in one vendor/version train.
- Release notes silently fixing validation.
-oss-sec posts listing same-vendor validation flaws together.

## What to do NOW
- Inventory which catalogs/metadata services run your data lake/lakehouse.
- Ask vendors for fixed versions and check CVE fix lists.
- Deny by default: least privilege on table/namespace creation, storage-location overlap validation, and metadata path checks.
- Monitor oss-sec/advisory feeds for same-class flaws.
