<!-- dive, 2026-12-03 07:57 PST. Written by an AI, not reviewed by a person. -->

**Deep dive · VAST Data Cosmos Labs — external security assessment (oss-security, Dec 03)**

**What it is**
An early-disclosure mailing-list post (Dec 03, 2026) from "Void Relic" claiming an external security assessment of the environment VAST Data operates at thecosmoslabs.com. Claims: 626 findings, 38 critical, spanning tenant isolation, host and cloud credential handling, and distribution-chain integrity. A link is given: https://github.com/voidrelic-security/vast-data-2026. This is a third-party claim, not a vendor advisory or NVD record — no CVE id exists in the material. Treat severity and counts as unverified until we can independently inspect the linked repo.

**Attack vector & preconditions**
Not specified in the material — no concrete CVEs, endpoints, or reproduction steps are published ("public edition contains no customer data, no credentials and no exploitation steps"). Stated areas: multi-tenant isolation, host/cloud credential handling, supply/distribution chain. These map to class-level risks: cross-tenant data access, over-privileged or leaked cloud/host credentials, and compromised artifacts — but actual exploitation preconditions are unknown.

**Who is exposed**
Not determinable from the material. "VAST Data operates at thecosmoslabs.com" — exposure depends on what that environment is and whether it faces untrusted tenants or holds cloud credentials. Do not assume all VAST Data deployments are affected; this assessment covers one environment/site, not the product line.

**Exploitation status**
No evidence of in-the-wild exploitation, public PoC, KEV listing, or ransomware use in the material. The technical edition with reproduction steps exists but was withheld and offered to VAST Data since 11 November 2026 — delivery was never accepted (no named technical contact, no transfer method).

**Vendor / company response**
Per the poster: 21 disclosure messages over 36 days to 12 named recipients (CEO, four co-founders, Chief Legal Officer — list truncated); five replies, all from VP of Finance; no security engineer engaged with technical content; no case number; reward-program terms never provided; final reply asserted the activity was unauthorized and reserved legal rights. This is an unresolved, contested disclosure by a third party — do not treat it as a confirmed vendor-confirmed breach.

**Detection**
No concrete indicators, logs or queries are given in the material; do not fabricate them. For this class (tenant isolation + credential handling + distribution chain), standard SOC checks worth running if we own the environment: unexpected cross-tenant access logs, cloud/host credential issuance or rotation anomalies, anomalous package/artifact downloads or unsigned-artifact fetches in build/deploy pipelines, and stale/unrotated keys. Treat as generic guidance, not findings.

**Mitigation & patching priority**
No patch exists; no CVE to track. Prioritize: verify the claims independently (inspect the linked repo, confirm repo owner, look for evidence the repo is real); if the environment is in-scope for the lab owner's lab or customers, ask VAST Data for a named technical contact and disclosure channel, demand tenant isolation and credential handling review; rotate/audit cloud and host credentials, and review distribution/artifact integrity until a verified fix lands.

**Researcher's take**
Real-sounding but unverifiable from here; the poster's disclosure hygiene raises the stakes and the skepticism. Key unknowns: repo authenticity, whether findings are accurate, VAST Data's true position. High curiosity, low confirmed severity. Bug-hunter follow-ups (on authorized systems only): tenant-isolation logic in the multi-tenant app, cloud credential scope/rotation, and artifact signing/verification in the distribution path. Do not run tools against their environment.

**What to prepare now**
Pre-stage tenant-isolation and credential-audit checklists; hold the "don't trust yet" line until VAST Data engages a technical contact; flag to the lab owner for potential out-of-band contact with VAST Data.
