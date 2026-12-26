# Kit: class-mtls-trust-boundary

Foresight kit for the **mTLS trust-boundary class**: peer-identity checks in mutual-TLS
decided by the wrong code, the wrong side of the wire, or stale cached state — so the
handshake completes and authentication is decorative.

Trigger: wolfSSL client-certificate bypasses fixed **without CVEs**
(oss-security, 2026-12-24/25, openwall.com/lists/oss-security/2026/12/25/3), plus same-shape
CVEs in libcurl (CVE-2025-14819, CVE-2025-4947), OpenSSL (CVE-2023-0286, CVE-2023-0466) and
Go crypto/tls (CVE-2025-68121). See FORESIGHT.md for the full variant analysis.

## Contents

- `FORESIGHT.md` — the pattern, confirmed evidence, variant analysis (what's likely next and
  how sure I am), early-warning signs, and what to do now.
- `detections/mtls-trust-boundary.rules` — Suricata rules (behaviour: mTLS service contacted
  with no client cert; rapid re-handshake probing; session-resumption handshakes).
- `detections/mtls_verify_anomaly.yml` — 3 Sigma rules (verify-failure on auth-required vhost;
  client-identity headers from untrusted sources; verification-failure burst correlation).
  YAML-parsed and validated (3 docs).
- `detections/hunt.md` — hunt queries: TLS-library inventory (SBOM-style), the bug-(A)
  observable (fail burst then success from same source), resumption cert-disappearance,
  identity-header leakage, FIPS-module exposure.
- `scripts/check_mtls_exposure.sh` — **read-only** host exposure check (package DB, bundled
  .so scan, nginx mTLS directives, Go binaries). Exit 0 clean / 1 exposed.
- `tests/test_check_mtls_exposure.sh` — 5 tests using a fake `dpkg-query` in a temp dir
  (incl. 5.9.5 boundary); all pass; temp dir cleaned by trap.

## Status of detections

- Sigma YAML: parsed with PyYAML (3 docs OK). Not run against a live SIEM here.
- Suricata rules: syntax follows the current ruleset conventions; suricata is not installed on
  this host, so they were **not** loaded/tested with `suricata -T`. Treat as first-draft rules
  to validate on your sensor.
- Check script: tested on this computer (clean host → exit 0; fake vulnerable wolfSSL → exit 1).

Defensive only. No exploit code, no scanning of other machines.