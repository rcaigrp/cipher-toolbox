# Class: CI/CD and privileged-control-plane authentication bypass / unauthorized access

## Pattern
Build servers, CI/CD runners, backup consoles and management planes expose an
HTTP/HTTPS admin surface. An "authentication bypass" bug lets an attacker act as
an authenticated admin (or an unauthenticated caller with unexpected reach) —
typically because the check is on the outer object (the session, the command)
rather than the inner one (the build agent, the repository, the credential, the
backup target). In one disclosure cycle: JetBrains TeamCity auth bypass exploited
the day after disclosure; Veeam flaws patched in August now actively exploited;
Acronis backup-plugin flaw exploited in the wild; OpenEMR bugs used for credential
theft. Pattern: privileged-but-internet-reachable admin plane -> bug -> exploit
within 24-48h of disclosure.

## Why more is coming
- Disclosure cadence is fast; exploit code appears within hours of a CVE being
  published. Build/backup planes are high-value targets (source code, releases,
  secrets, production backup/restore capability).
- These systems are frequently placed on shared networks and inventoried-last.
- Auth bypass class (not a specific CVE) recurs: every new endpoint, plugin or
  agent-registration path is a fresh opportunity for the same mistake.

## Likely next products / variants (confidence)
- CI/CD/build tooling (high confidence): Jenkins, GitLab CI, GitHub Actions
  runners, CircleCI, Azure DevOps — same design (agent registration, plugin
  marketplace, admin API).
- Backup/recovery tooling (high): Veeam, Acronis, Commvault, Rubrik, Kasten —
  admin UIs, agent push/pull, REST APIs.
- Observability/config/orchestration planes (medium): Consul, etcd, Kubernetes
  apiserver admin endpoints, service meshes, AI-agent orchestrators.
- Identity/IAM shims (medium): Entra ID-adjacent tooling, OAuth relay servers.

## Early-warning signs to watch
- CVE disclosed for a build/backup/admin plane with an "auth bypass" or
  "improper verification" CWE description.
- Vendor release notes mentioning "security fixes" with no named CVE.
- ZDI/oss-security "upcoming" entries for CI/CD or backup vendors.
- CISA KEV / CCCS alerts adding a new build/backup product.
- Vendor advisories about unauthenticated registration/admin endpoints.

## What a team should do NOW
- Inventory every internet-reachable build/backup/admin plane and confirm its
  version; verify the August/September/December fixes are applied.
- Restrict admin and agent-inbound ports to VPN/bastion; require SSO + MFA on
  the admin console; disable default/edge listeners.
- Rotate credentials that may have been exposed via build logs/agents; audit
  recent builds and backups for anomalous agent registrations or restores.
- Turn on logging at the plane (authn, admin actions, agent pushes) and alert
  on failure bursts or off-hours admin actions.
- Treat any newly disclosed auth-bypass in CI/CD or backup as an incident-
  class item, not a routine patch.
